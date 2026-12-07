process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0';

const plist = require('plist');
const crypto = require('crypto');
const WebSocket = require('ws');

// Mirror Dadoum/Provision's ProvisioningSession (the reference that actually
// provisions against Apple). The old hand-rolled headers/URL caused GSA error
// -29003: wrong endpoint (hardcoded MidService path instead of the
// GsService2/lookup URL bag) and stale X-Apple-Baa-* headers.
//
// The client-info sent while provisioning MUST match the platform of the ADI the
// backend loads. The backend is now anisette-server-rs with `--backend macos`
// (genuine Apple macOS ADI via Unicorn), so we provision as macOS. Android ADI was
// rejected by GSA login with -22410; macOS ADI is accepted. Override via env.
const CLIENT_INFO = process.env.ANISETTE_CLIENT_INFO
    || "<MacBookPro16,2> <macOS;26.7.1;25G241> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
const USER_AGENT = process.env.ANISETTE_USER_AGENT
    || "akd/1.0 CFNetwork/3860.100.1 Darwin/25.0.0";
// macOS V3 provisioning: the pinned native binary leaves routing info at 0, so the
// client (us) MUST forward X-Apple-I-MD-RINFO in the finish message. macOS routing
// = 67437824 (0x04050000). Android/Windows default it (17106176 / 84215040).
const PROVISION_RINFO = parseInt(process.env.ANISETTE_PROVISION_RINFO || '67437824', 10);
const PROVISION_TIMEOUT_MS = parseInt(process.env.PROVISION_TIMEOUT_MS || '20000', 10);

function wsUrlFor(backend) {
    return backend.replace(/^http/, 'ws') + '/v3/provisioning_session';
}

// The server turns the 16 identifier bytes we send into its ADI identifier via
//   identifier = UUID(bytes).toString();  adi.identifier = identifier.toUpper()[0..16]
// (app.d /v3/provisioning_session). ProvisioningSuccess does NOT echo it back, so
// we must reproduce the exact same string and store it — adi.pb is bound to it,
// and get_headers later must be given this identical 16-char value.
function adiIdentifierFromBytes(buf) {
    const h = buf.toString('hex'); // 32 lowercase hex chars
    const uuid = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
    return uuid.toUpperCase().slice(0, 16); // e.g. "A1B2C3D4-E5F6-78"
}

function clientTime() {
    // Clock.currTime().stripMilliseconds().toISOExtString() — UTC with offset.
    return new Date().toISOString().replace(/\.\d{3}Z$/, '+00:00');
}

// Same header set the Provision `request` object carries (constructor) plus the
// per-POST X-Apple-I-Client-Time. NO X-Apple-Baa-* headers. The reference uses a
// single stateful request (keep-alive + cookie jar) across lookup/start/finish;
// we reproduce that by carrying cookies in a per-session jar — without it Apple
// treats start and finish as different environments (-29003).
function baseHeaders(device, jar) {
    const h = {
        "User-Agent": USER_AGENT,
        "Content-Type": "application/x-www-form-urlencoded",
        "Connection": "keep-alive",
        "X-Mme-Device-Id": device.uniqueDeviceIdentifier,
        // Session kendi client-info'sunu (macOS/iPhone) verebilir; yoksa global varsayılan.
        "X-MMe-Client-Info": device.clientInfo || CLIENT_INFO,
        "X-Apple-I-MD-LU": device.localUserUUID,
        "X-Apple-Client-App-Name": "Setup",
        "X-Apple-I-Client-Time": clientTime()
    };
    if (jar && jar.size) {
        h["Cookie"] = [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    }
    return h;
}

// Apple returns an HTML error page (not a plist) when it throttles/rate-limits
// rapid provisioning. plist.parse() would then throw a cryptic "tag mismatch".
// Detect a non-plist body and throw a legible error instead.
function parsePlist(text, status, label) {
    const head = (text || '').replace(/^﻿/, '').trimStart();
    const looksPlist = head.startsWith('<?xml') || head.startsWith('<plist') || head.startsWith('bplist');
    if (!looksPlist) {
        const snippet = head.replace(/\s+/g, ' ').slice(0, 120);
        const hint = ([429, 403, 503, 502, 504].includes(status) || /rate|throttl|too many|unavailable/i.test(snippet))
            ? ' (Apple throttling/rate-limit — slow down provisioning)' : '';
        throw new Error(`${label}: non-plist response HTTP ${status}${hint}: ${snippet}`);
    }
    return plist.parse(text);
}

function collectCookies(res, jar) {
    const setCookies = typeof res.headers.getSetCookie === 'function'
        ? res.headers.getSetCookie()
        : (res.headers.get('set-cookie') ? [res.headers.get('set-cookie')] : []);
    for (const sc of setCookies) {
        const pair = sc.split(';')[0];
        const eq = pair.indexOf('=');
        if (eq > 0) jar.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
    }
}

// URL bag from GsService2/lookup. Fetched per session so its cookies seed the jar
// that start/finish then carry.
async function getUrlBag(device, jar) {
    const res = await fetch("https://gsa.apple.com/grandslam/GsService2/lookup", {
        method: "GET",
        headers: baseHeaders(device, jar)
    });
    collectCookies(res, jar);
    const parsed = parsePlist(await res.text(), res.status, 'lookup URL bag');
    const urls = (parsed && parsed.urls) || (parsed && parsed.Response && parsed.Response.urls);
    if (!urls || !urls.midStartProvisioning || !urls.midFinishProvisioning) {
        throw new Error('URL bag missing midStart/midFinishProvisioning');
    }
    return urls;
}

async function startProvision(device, jar, urls) {
    const response = await fetch(urls.midStartProvisioning, {
        method: "POST",
        headers: baseHeaders(device, jar),
        body: plist.build({ "Header": {}, "Request": {} })
    });
    collectCookies(response, jar);
    return parsePlist(await response.text(), response.status, 'startProvisioning')["Response"];
}

async function endProvision(device, jar, urls, cpim) {
    const response = await fetch(urls.midFinishProvisioning, {
        method: "POST",
        headers: baseHeaders(device, jar),
        body: plist.build({ "Header": {}, "Request": { "cpim": cpim } })
    });
    collectCookies(response, jar);
    const text = await response.text();
    const parsed = parsePlist(text, response.status, 'finishProvisioning')["Response"];
    if (process.env.DEBUG_PROVISION && (!parsed || parsed.ptm === undefined)) {
        console.error(`[anisetteMaker] finishProvisioning HTTP ${response.status} Response=${JSON.stringify(parsed)} | raw head: ${text.slice(0, 600)}`);
    }
    return parsed;
}

// Provision against ONE backend over the v3 WebSocket. The server drives the ADI
// crypto; this client relays spim/cpim to Apple with the correct headers/URLs.
async function provisionOnce(backend) {
    const device = {
        uniqueDeviceIdentifier: crypto.randomUUID().toUpperCase(),
        localUserUUID: crypto.randomBytes(32).toString('hex').toUpperCase()
    };
    const jar = new Map();   // cookies shared across lookup/start/finish
    let adiIdentifier = null; // the identifier the server derived from our bytes

    // anisette-server-rs waits only ~3s for `spim` after GiveStartProvisioningData,
    // but Apple's lookup + startProvisioning together take ~4s, so doing them lazily
    // on that message always loses the race (server sends "Timeout"). The spim is a
    // function of our device headers only — independent of the WS identifier — so we
    // fetch the URL bag and spim UP FRONT, before connecting, and reply instantly.
    const urls = await getUrlBag(device, jar);
    const spim = (await startProvision(device, jar, urls)).spim;

    return new Promise((resolve, reject) => {
        let settled = false;
        let ws;
        const done = (fn, arg) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            try { ws && ws.close(); } catch (_) {}
            fn(arg);
        };
        const timer = setTimeout(() => done(reject, new Error(`provision timeout on ${backend}`)), PROVISION_TIMEOUT_MS);

        try {
            ws = new WebSocket(wsUrlFor(backend));
        } catch (err) {
            return done(reject, err);
        }

        ws.on('message', async (message) => {
            try {
                const json_data = JSON.parse(message);
                const result = json_data["result"];
                if (result === "GiveIdentifier") {
                    const bytes = crypto.randomBytes(16);
                    // anisette-server-rs binds adi.pb to the exact base64 string we send
                    // here, and its /v3/get_headers expects that SAME base64 as `identifier`
                    // (NOT the koftrciali-style derived 16-char UUID slice). Store the base64.
                    adiIdentifier = bytes.toString('base64');
                    ws.send(JSON.stringify({ "identifier": adiIdentifier }));
                } else if (result === "Timeout" || result === "InvalidIdentifier") {
                    done(reject, new Error(`provisioning rejected by ${backend}: ${result}`));
                } else if (result === "StartProvisioningError" || result === "EndProvisioningError") {
                    done(reject, new Error(`${result} on ${backend}: ${json_data["message"] || ''}`));
                } else if (result === "GiveStartProvisioningData") {
                    // spim already fetched up front -> reply instantly (beats the ~3s window).
                    ws.send(JSON.stringify({ "spim": spim }));
                } else if (result === "GiveEndProvisioningData") {
                    const { ptm, tk } = await endProvision(device, jar, urls, json_data["cpim"]);
                    // macOS backend needs RINFO forwarded here (native binary leaves it 0).
                    ws.send(JSON.stringify({ "ptm": ptm, "tk": tk, "X-Apple-I-MD-RINFO": PROVISION_RINFO }));
                } else if (result === "ProvisioningSuccess") {
                    done(resolve, {
                        SessionID: crypto.randomUUID(),
                        adi_pb: json_data["adi_pb"],
                        Device: {
                            adiIdentifier,   // the value the server bound adi.pb to
                            localUserUUID: device.localUserUUID,
                            uniqueDeviceIdentifier: device.uniqueDeviceIdentifier
                        }
                    });
                } else {
                    // intermediate/unknown message: keep waiting (timeout is the safety net)
                }
            } catch (err) {
                done(reject, err);
            }
        });

        ws.on('error', (err) => done(reject, new Error(`WebSocket error on ${backend}: ${err.message}`)));
    });
}

// Try across several backends (retry on failure). backendProvider() returns an
// ordered candidate list (healthy first).
async function createAnisette(backendProvider, maxRetries) {
    let candidates;
    if (typeof backendProvider === 'function') candidates = backendProvider();
    else if (Array.isArray(backendProvider)) candidates = backendProvider;
    else if (typeof backendProvider === 'string') candidates = [backendProvider];
    else throw new Error('createAnisette: backendProvider required');

    const tries = Math.min(maxRetries || candidates.length, candidates.length);
    let lastErr;
    for (let i = 0; i < tries; i++) {
        try { return await provisionOnce(candidates[i]); }
        catch (err) { lastErr = err; }
    }
    throw lastErr || new Error('createAnisette: no backend reachable');
}

// Apple HTTPS helpers (exported for the socket / C++ provisioning orchestration).
// spim/cpim/ptm/tk are all carried as base64 STRINGs in Apple's plist; the C++ worker
// does the base64 decode/encode internally, so they are relayed through as-is.
module.exports = {
    createAnisette, provisionOnce,
    getUrlBag, startProvision, endProvision, baseHeaders,
    CLIENT_INFO, USER_AGENT, PROVISION_RINFO,
};
