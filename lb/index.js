'use strict';
// Anisette load balancer — native C++ (macOS CoreADI) edition.
// Replaces the old WS anisette-v3-server instances with a C++ `adi-serve`
// worker pool that the LB manages itself:
//   - /Session/:id   -> get_headers from the pool over a socket (hot path, local).
//   - /CreateSession -> Apple HTTPS (here) + a fresh C++ --provision worker (start/finish).
const crypto = require('crypto');
const { Sequelize, DataTypes } = require('sequelize');
const express = require('express');
const { Pool, runProvisionWorker } = require('./cpp-pool');
const {
    getUrlBag, startProvision, endProvision, PROVISION_RINFO,
} = require('./anisetteMaker');

const app = express();
const PORT = parseInt(process.env.PORT || '7009', 10);

// --- C++ worker pool (inside the LB; it tracks healthy workers itself) ---
const pool = new Pool();
console.log(`[lb] C++ header pool: ${pool.workers.length} worker`);

// --- DB ---
const DB_PATH = process.env.DB_PATH || './anisette.db';
const sequelize = new Sequelize({ dialect: 'sqlite', storage: DB_PATH, logging: false });
const Anisettes = sequelize.define('Anisettes', {
    id: { type: DataTypes.UUID, defaultValue: Sequelize.UUIDV4, primaryKey: true, allowNull: false },
    adi_pb: { type: DataTypes.TEXT, allowNull: false },
    identifier: { type: DataTypes.TEXT, allowNull: false },
    localUserUUID: { type: DataTypes.TEXT, allowNull: false },
    uniqueDeviceIdentifier: { type: DataTypes.TEXT, allowNull: false },
}, { timestamps: false });
sequelize.sync()
    .then(() => console.log(`[lb] DB synced at ${DB_PATH}`))
    .catch(err => console.error('[lb] DB sync error:', err));

app.use(express.json());

app.get('/health', (req, res) => {
    const s = pool.status();
    res.json({ status: s.healthy > 0 ? 'ready' : 'degraded', ...s });
});

// --- CreateSession: Apple HTTPS + a fresh C++ provision worker ---
async function createSession() {
    const device = {
        uniqueDeviceIdentifier: crypto.randomUUID().toUpperCase(),
        localUserUUID: crypto.randomBytes(32).toString('hex').toUpperCase(),
    };
    const identifier = crypto.randomBytes(16).toString('base64'); // adi_pb is bound to this base64
    const jar = new Map();

    // Apple: URL bag + start (spim) — same as the WS version, fetched up-front.
    const urls = await getUrlBag(device, jar);
    const spim = (await startProvision(device, jar, urls)).spim; // base64 string

    const worker = runProvisionWorker();
    try {
        await worker.readyP;
        const r1 = await worker.send({ op: 'start', spim });          // -> {ok,cpim(base64)}
        if (!r1 || r1.ok === false) throw new Error(`cpp start: ${r1 && r1.error}`);
        const finish = await endProvision(device, jar, urls, r1.cpim); // Apple -> {ptm,tk} base64
        const r2 = await worker.send({
            op: 'finish', ptm: finish.ptm, tk: finish.tk,
            rinfo: PROVISION_RINFO, identifier,
        });                                                            // -> {ok,adi_pb(base64)}
        if (!r2 || r2.ok === false) throw new Error(`cpp finish: ${r2 && r2.error}`);
        return {
            SessionID: crypto.randomUUID(),
            adi_pb: r2.adi_pb,
            Device: {
                adiIdentifier: identifier,
                localUserUUID: device.localUserUUID,
                uniqueDeviceIdentifier: device.uniqueDeviceIdentifier,
            },
        };
    } finally {
        worker.close();
    }
}

app.get('/CreateSession', async (req, res) => {
    try {
        const json_data = await createSession();
        await Anisettes.create({
            id: json_data.SessionID,
            adi_pb: json_data.adi_pb,
            identifier: json_data.Device.adiIdentifier,
            localUserUUID: json_data.Device.localUserUUID,
            uniqueDeviceIdentifier: json_data.Device.uniqueDeviceIdentifier,
        });
        res.status(200).json(json_data);
    } catch (error) {
        console.error('[lb] CreateSession failed:', error.message);
        res.status(503).json({ message: 'Error creating session', error: error.message });
    }
});

// --- Session: sign using the C++ header pool ---
app.get('/Session/:id', async (req, res) => {
    try {
        const session = await Anisettes.findOne({ where: { id: req.params.id } });
        if (!session) return res.status(404).json({ message: 'Session not found' });

        const r = await pool.headers({ adi_pb: session.adi_pb, identifier: session.identifier });
        const h = (r && r.headers) || r || {};
        res.json({
            'X-Apple-I-Client-Time': (new Date()).toISOString().split('.')[0] + 'Z',
            'X-Apple-I-MD': h['X-Apple-I-MD'],
            'X-Apple-I-MD-M': h['X-Apple-I-MD-M'],
            'X-Apple-I-MD-RINFO': h['X-Apple-I-MD-RINFO'] || 67437824,
            'X-Apple-I-MD-LU': session.localUserUUID,
            'X-Apple-I-SRL-NO': '0',
            // Cikti client-info'su da provisioning ile AYNI (macOS) olsun — anisetteMaker.js
            // ANISETTE_CLIENT_INFO ile birebir; boylece ADI platformu (macOS) ile tutarli.
            'X-MMe-Client-Info': process.env.LB_CLIENT_INFO || process.env.ANISETTE_CLIENT_INFO
                || '<MacBookPro16,2> <macOS;26.7.1;25G241> <com.apple.AuthKit/1 (com.apple.akd/1.0)>',
            'X-Apple-I-TimeZone': '+00',
            'X-Apple-Locale': 'en_US',
            'X-Mme-Device-Id': session.uniqueDeviceIdentifier,
        });
    } catch (error) {
        console.error('[lb] Session failed:', error.message);
        res.status(503).json({ message: 'Error retrieving session', error: error.message });
    }
});

// --- 2FA: OFFLINE doğrulama kodu (CoreADI Gen2FACode) ---
// GET /Session/:id/2fa?dsid=<hesabın gerçek DSID'si>  -> { code, dsid }
// NOT: kod üretmek için makine o DSID için provision/sync edilmiş olmalı; değilse
// ADI hata döndürür (ör. -45001). DSID=-2 generic anisette kimliğidir (gerçek hesap değil).
app.get('/Session/:id/2fa', async (req, res) => {
    try {
        const session = await Anisettes.findOne({ where: { id: req.params.id } });
        if (!session) return res.status(404).json({ message: 'Session not found' });
        const dsid = req.query.dsid;
        if (dsid === undefined || dsid === '')
            return res.status(400).json({ message: 'dsid (account DsPrsId) gerekli' });
        const r = await pool.code({ adi_pb: session.adi_pb, identifier: session.identifier, dsid: String(dsid) });
        res.json({ code: r && r.code, dsid: String(dsid) });
    } catch (error) {
        console.error('[lb] 2fa failed:', error.message);
        res.status(502).json({ message: 'Error generating 2FA code', error: error.message });
    }
});

app.post('/addhesap', async (req, res) => {
    try { await Anisettes.create(req.body.hesap); res.json({ ok: true }); }
    catch (error) { res.status(400).json({ ok: false, error: error.message }); }
});

const server = app.listen(PORT, () => console.log(`[lb] Load balancer (C++) at http://0.0.0.0:${PORT}`));

function shutdown() { try { pool.stop(); } catch (_) {} try { server.close(); } catch (_) {} setTimeout(() => process.exit(0), 1500); }
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
