'use strict';
// Anisette load balancer — native C++ (macOS CoreADI) edition.
// Replaces the old WS anisette-v3-server instances with a C++ `adi-serve`
// worker pool that the LB manages itself:
//   - /Session/:id   -> get_headers from the pool over a socket (hot path, local).
//   - /CreateSession -> Apple HTTPS (here) + a fresh C++ --provision worker (start/finish).
const crypto = require('crypto');
const path = require('path');
const { execFileSync } = require('child_process');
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

// --- Sentetik ama iyi-biçimli Mac SMBIOS kimliği (serial / MLB / ROM) ---
// Gerçek akd'nin GsService2 cpd'si X-Apple-I-SRL-NO + MLB + ROM taşıyor; kontrollü Frida
// testi ptkn'in trust için GEREKSİZ, bu donanım attestation'ının belirleyici olduğunu
// gösterdi. Her session kendi tutarlı "Mac" kimliğini provisioning'de üretir, DB'de saklar.
const SMBIOS_CS = 'CDFGHJKLMNPQRTVWXY0123456789';
function randCs(n) { let s = ''; for (let i = 0; i < n; i++) s += SMBIOS_CS[crypto.randomInt(SMBIOS_CS.length)]; return s; }
function makeSmbios() {
    return {
        serial: 'C02' + randCs(9),             // 12 char (iMac/MacBook düzeni)
        mlb: 'C02' + randCs(14),               // 17 char main-logic-board
        rom: crypto.randomBytes(6).toString('hex'), // 12 hex (en0 MAC/ROM)
    };
}

// --- NAC/Absinthe device-info (plaintext) ---
// NAS'ı imzalayan (nac-serve) bu ham cihaz bilgisini encrypt'leyip 5 FairPlay
// anahtarını ÜRETİR (encrypt whitebox). Burada SADECE geçerli bir iMac19,1
// kimliği üretip döneriz. Serial/MLB macserial ile (Apple-geçerli format;
// NAC basit 'C02'+rand değil gerçek SMBIOS bekliyor — gen_vmfree.py ile birebir).
const MACSERIAL = process.env.MACSERIAL || path.join(__dirname, 'bin', 'macserial');
function genMacSerial() {
    const out = execFileSync(MACSERIAL, ['-m', 'iMac19,1', '-n', '1'], { encoding: 'utf8' });
    for (const line of out.split('\n')) {
        if (line.includes('|') && !line.includes('Warning')) {
            const [serial, mlb] = line.split('|').map((s) => s.trim());
            if (serial && mlb) return { serial, mlb };
        }
    }
    throw new Error('macserial çıktısı parse edilemedi: ' + out);
}
function makeNacDeviceInfo() {
    const { serial, mlb } = genMacSerial();
    const mac = Buffer.concat([Buffer.from([crypto.randomBytes(1)[0] & 0xFE]), crypto.randomBytes(5)]); // unicast
    return {
        serial,                                       // IOPlatformSerialNumber (ascii)
        mlb,                                          // MLB (ascii)
        rom: crypto.randomBytes(6).toString('hex'),   // 6 byte -> ROM
        mac: mac.toString('hex'),                     // 6 byte -> IOMACAddress
        platform_uuid: crypto.randomUUID().toUpperCase(), // IOPlatformUUID
        boot_uuid: crypto.randomUUID().toUpperCase(),     // boot-uuid = root disk uuid
    };
}

// --- Cihaz tipi & client-info ---
// macOS: SMBIOS (serial/MLB/ROM) taşır. iPhone: SMBIOS YOK (iPhone anisette'i bu
// Mac alanlarını göndermez); sadece MD/MD-M/RINFO/MD-LU/Device-Id + iPhone client-info.
const CLIENT_INFO_MACOS = process.env.LB_CLIENT_INFO || process.env.ANISETTE_CLIENT_INFO
    || '<MacBookPro16,2> <macOS;26.7.1;25G241> <com.apple.AuthKit/1 (com.apple.akd/1.0)>';
const CLIENT_INFO_IPHONE = process.env.LB_CLIENT_INFO_IPHONE
    || '<iPhone14,2> <iPhone OS;17.6.1;21G93> <com.apple.AuthKit/1 (com.apple.akd/1.0)>';
function normDeviceType(v) { return String(v || 'macos').toLowerCase() === 'iphone' ? 'iphone' : 'macos'; }
function clientInfoFor(deviceType) { return deviceType === 'iphone' ? CLIENT_INFO_IPHONE : CLIENT_INFO_MACOS; }

// --- DB ---
const DB_PATH = process.env.DB_PATH || './anisette.db';
const sequelize = new Sequelize({ dialect: 'sqlite', storage: DB_PATH, logging: false });
const Anisettes = sequelize.define('Anisettes', {
    id: { type: DataTypes.UUID, defaultValue: Sequelize.UUIDV4, primaryKey: true, allowNull: false },
    adi_pb: { type: DataTypes.TEXT, allowNull: false },
    identifier: { type: DataTypes.TEXT, allowNull: false },
    localUserUUID: { type: DataTypes.TEXT, allowNull: false },
    uniqueDeviceIdentifier: { type: DataTypes.TEXT, allowNull: false },
    serial: { type: DataTypes.TEXT, allowNull: true },
    mlb: { type: DataTypes.TEXT, allowNull: true },
    rom: { type: DataTypes.TEXT, allowNull: true },
    device_type: { type: DataTypes.TEXT, allowNull: true, defaultValue: 'macos' },
    nac_device_info: { type: DataTypes.TEXT, allowNull: true }, // NAC device-info (JSON), lazy
}, { timestamps: false });
sequelize.sync({ alter: true })
    .then(() => console.log(`[lb] DB synced at ${DB_PATH}`))
    .catch(err => console.error('[lb] DB sync error:', err));

app.use(express.json());

app.get('/health', (req, res) => {
    const s = pool.status();
    res.json({ status: s.healthy > 0 ? 'ready' : 'degraded', ...s });
});

// --- CreateSession: Apple HTTPS + a fresh C++ provision worker ---
async function createSession(deviceType = 'macos') {
    deviceType = normDeviceType(deviceType);
    const isIphone = deviceType === 'iphone';
    const device = {
        uniqueDeviceIdentifier: crypto.randomUUID().toUpperCase(),
        localUserUUID: crypto.randomBytes(32).toString('hex').toUpperCase(),
        clientInfo: clientInfoFor(deviceType), // provisioning client-info = platform ile tutarlı
    };
    const identifier = crypto.randomBytes(16).toString('base64'); // adi_pb is bound to this base64
    const smbios = isIphone ? null : makeSmbios(); // iPhone'da SMBIOS YOK; macOS'ta tutarlı donanım kimliği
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
            deviceType,
            smbios,                       // iPhone'da null
            clientInfo: device.clientInfo,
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

// GET /CreateSession?device=macos|iphone  (varsayılan macos)
app.get('/CreateSession', async (req, res) => {
    try {
        const deviceType = normDeviceType(req.query.device || req.query.type);
        const json_data = await createSession(deviceType);
        await Anisettes.create({
            id: json_data.SessionID,
            adi_pb: json_data.adi_pb,
            identifier: json_data.Device.adiIdentifier,
            localUserUUID: json_data.Device.localUserUUID,
            uniqueDeviceIdentifier: json_data.Device.uniqueDeviceIdentifier,
            serial: json_data.smbios ? json_data.smbios.serial : null,
            mlb: json_data.smbios ? json_data.smbios.mlb : null,
            rom: json_data.smbios ? json_data.smbios.rom : null,
            device_type: json_data.deviceType,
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

        const deviceType = normDeviceType(session.device_type);
        const isIphone = deviceType === 'iphone';

        // macOS: eski session'larda SMBIOS yoksa üret + kalıcılaştır (geriye-uyum).
        // iPhone: SMBIOS taşımaz -> üretme/gönderme.
        if (!isIphone && (!session.serial || !session.mlb || !session.rom)) {
            const sm = makeSmbios();
            session.serial = session.serial || sm.serial;
            session.mlb = session.mlb || sm.mlb;
            session.rom = session.rom || sm.rom;
            try { await session.save(); } catch (_) {}
        }

        const r = await pool.headers({ adi_pb: session.adi_pb, identifier: session.identifier });
        const h = (r && r.headers) || r || {};
        const out = {
            'X-Apple-I-Client-Time': (new Date()).toISOString().split('.')[0] + 'Z',
            'X-Apple-I-MD': h['X-Apple-I-MD'],
            'X-Apple-I-MD-M': h['X-Apple-I-MD-M'],
            'X-Apple-I-MD-RINFO': h['X-Apple-I-MD-RINFO'] || 67437824,
            'X-Apple-I-MD-LU': session.localUserUUID,
            // client-info provisioning ile AYNI platform (macOS/iPhone) -> ADI tutarlı.
            'X-MMe-Client-Info': clientInfoFor(deviceType),
            'X-Apple-I-TimeZone': '+00',
            'X-Apple-Locale': 'en_US',
            'X-Mme-Device-Id': session.uniqueDeviceIdentifier,
        };
        // SMBIOS yalnız macOS'ta (iPhone anisette'i serial/MLB/ROM göndermez).
        if (!isIphone) {
            out['X-Apple-I-SRL-NO'] = session.serial;
            out['X-Apple-I-MLB'] = session.mlb;
            out['X-Apple-I-ROM'] = session.rom;
        }
        res.json(out);
    } catch (error) {
        console.error('[lb] Session failed:', error.message);
        res.status(503).json({ message: 'Error retrieving session', error: error.message });
    }
});

// --- 2FA: OFFLINE doğrulama kodu (CoreADI Gen2FACode) ---
// GET /Session/:id/2fa  -> { code, dsid }
// DSID HER ZAMAN -2 (generic anisette kimliği): akd de lokalde ADI op'larında -2 kullanıyor
// ve kod adi.pb secret'ından + zaman penceresinden üretiliyor; hesabın gerçek DSID'si GEREKMİYOR.
const GEN_2FA_DSID = '-2';
app.get('/Session/:id/2fa', async (req, res) => {
    try {
        const session = await Anisettes.findOne({ where: { id: req.params.id } });
        if (!session) return res.status(404).json({ message: 'Session not found' });
        const r = await pool.code({ adi_pb: session.adi_pb, identifier: session.identifier, dsid: GEN_2FA_DSID });
        res.json({ code: r && r.code, dsid: GEN_2FA_DSID });
    } catch (error) {
        console.error('[lb] 2fa failed:', error.message);
        res.status(502).json({ message: 'Error generating 2FA code', error: error.message });
    }
});

// --- NAC device-info: NAS imzalayan (nac-serve) için ham cihaz bilgisi ---
// GET /Session/:id/device-info -> { serial, mlb, rom, mac, platform_uuid, boot_uuid }
// Session başına BİR kez üretilir + DB'de saklanır (boot_uuid sabit kalmalı:
// kbjfrfpoJU=encrypt(boot_uuid) ona bağlı). anisette-native encrypt YAPMAZ.
app.get('/Session/:id/device-info', async (req, res) => {
    try {
        const session = await Anisettes.findOne({ where: { id: req.params.id } });
        if (!session) return res.status(404).json({ message: 'Session not found' });
        let di = null;
        if (session.nac_device_info) {
            try { di = JSON.parse(session.nac_device_info); } catch (_) { di = null; }
        }
        if (!di) {
            di = makeNacDeviceInfo();
            session.nac_device_info = JSON.stringify(di);
            try { await session.save(); } catch (_) {}
        }
        res.json(di);
    } catch (error) {
        console.error('[lb] device-info failed:', error.message);
        res.status(502).json({ message: 'Error generating device info', error: error.message });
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
