'use strict';
// C++ worker pool: the LB itself starts and supervises the native adi-serve
// (macOS CoreADI) processes. Replaces the old WS anisette-v3-server instances.
//
// Two kinds of worker:
//  - HEADER pool: long-lived `adi-serve <host:port> [binary]`. The LB keeps ONE
//    persistent TCP connection per worker, line-JSON `{adi_pb,identifier}` -> `{ok,headers}`.
//    Round-robin + health (is the connection alive). Respawn on crash.
//  - PROVISION worker: `adi-serve --provision <host:port> [binary]`, ONE-SHOT per
//    CreateSession (fresh boot, random host_uuid). Exits after start/finish.
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');

// Repo-relative defaults (from lb/ -> ../native/...). Override via env.
const ADI_SERVE = process.env.ADI_SERVE
    || path.join(__dirname, '..', 'native', 'build-release', 'adi-serve');
const ADI_BINARY = process.env.ADI_BINARY
    || path.join(__dirname, '..', 'native', 'assets', 'local', 'CoreADI-26.x86_64');
const POOL_SIZE = parseInt(process.env.POOL_SIZE || '8', 10);
const WORKER_BASE_PORT = parseInt(process.env.WORKER_BASE_PORT || '8100', 10);
const WORKER_HOST = process.env.WORKER_HOST || '127.0.0.1';
const PROVISION_BASE_PORT = parseInt(process.env.PROVISION_BASE_PORT || '8600', 10);
const REQUEST_TIMEOUT_MS = parseInt(process.env.WORKER_TIMEOUT_MS || '8000', 10);

const now = () => new Date().toISOString().split('.')[0].replace('T', ' ');
const log = (...a) => console.log(`[pool ${now()}]`, ...a);
const sleep = ms => new Promise(r => setTimeout(r, ms));

// One worker process + serial requests over its single persistent connection.
class HeaderWorker {
    constructor(index) {
        this.index = index;
        this.port = WORKER_BASE_PORT + index;
        this.proc = null;
        this.sock = null;
        this.ready = false;
        this.buf = '';
        this.queue = [];       // bekleyen {resolve,reject,timer}
        this.restarts = 0;
        this.shuttingDown = false;
        this.inflight = 0;     // bu worker'daki aktif istek (0/1 — seri)
        this.spawn();
    }
    spawn() {
        this.ready = false;
        const proc = spawn(ADI_SERVE, [`${WORKER_HOST}:${this.port}`, ADI_BINARY],
            { stdio: ['ignore', 'pipe', 'inherit'] });
        this.proc = proc;
        let out = '';
        proc.stdout.on('data', d => {
            out += d.toString();
            if (!this.ready && out.includes('READY')) { this.connect(); }
        });
        proc.on('exit', (code, sig) => {
            this.proc = null; this.ready = false;
            if (this.sock) { try { this.sock.destroy(); } catch (_) {} this.sock = null; }
            this.failAll(new Error(`worker ${this.index} exited code=${code} sig=${sig}`));
            if (this.shuttingDown) return;
            this.restarts++;
            const backoff = 500;
            log(`worker ${this.index} (port ${this.port}) exited code=${code} -> respawn in ${backoff}ms (#${this.restarts})`);
            setTimeout(() => { if (!this.shuttingDown) this.spawn(); }, backoff);
        });
        proc.on('error', err => log(`worker ${this.index} spawn error: ${err.message}`));
    }
    connect() {
        const sock = net.connect(this.port, WORKER_HOST, () => {
            this.ready = true;
            log(`worker ${this.index} ready on ${this.port}`);
        });
        sock.setNoDelay(true);
        this.sock = sock;
        sock.on('data', d => {
            this.buf += d.toString();
            let nl;
            while ((nl = this.buf.indexOf('\n')) >= 0) {
                const line = this.buf.slice(0, nl); this.buf = this.buf.slice(nl + 1);
                const job = this.queue.shift();
                if (!job) continue;
                clearTimeout(job.timer); this.inflight--;
                try { job.resolve(JSON.parse(line)); }
                catch (e) { job.reject(new Error('worker bad json: ' + line.slice(0, 80))); }
            }
        });
        sock.on('error', () => {}); // exit handler toparlar
        sock.on('close', () => { this.ready = false; });
    }
    failAll(err) {
        const q = this.queue; this.queue = []; this.inflight = 0;
        for (const j of q) { clearTimeout(j.timer); j.reject(err); }
    }
    healthy() { return this.ready && this.sock && !this.sock.destroyed; }
    // {adi_pb, identifier} -> response (serial: queued on the same connection)
    request(payload) {
        return new Promise((resolve, reject) => {
            if (!this.healthy()) return reject(new Error(`worker ${this.index} not ready`));
            const timer = setTimeout(() => {
                const i = this.queue.findIndex(j => j.timer === timer);
                if (i >= 0) this.queue.splice(i, 1);
                this.inflight = Math.max(0, this.inflight - 1);
                reject(new Error(`worker ${this.index} timeout`));
            }, REQUEST_TIMEOUT_MS);
            this.queue.push({ resolve, reject, timer });
            this.inflight++;
            this.sock.write(JSON.stringify(payload) + '\n');
        });
    }
    stop() { this.shuttingDown = true; try { this.sock && this.sock.destroy(); } catch (_) {} try { this.proc && this.proc.kill('SIGTERM'); } catch (_) {} }
}

class Pool {
    constructor() {
        this.workers = Array.from({ length: POOL_SIZE }, (_, i) => new HeaderWorker(i));
        this.cursor = 0;
    }
    // Pick the least-busy healthy worker (round-robin starting point).
    pick() {
        const n = this.workers.length;
        let best = null;
        for (let k = 0; k < n; k++) {
            const w = this.workers[(this.cursor + k) % n];
            if (!w.healthy()) continue;
            if (!best || w.inflight < best.inflight) best = w;
            if (best.inflight === 0) break;
        }
        this.cursor = (this.cursor + 1) % n;
        return best;
    }
    async headers({ adi_pb, identifier }, maxRetries = 3) {
        let lastErr;
        for (let i = 0; i < maxRetries; i++) {
            const w = this.pick();
            if (!w) { lastErr = new Error('no healthy worker'); await sleep(100); continue; }
            try {
                const r = await w.request({ adi_pb, identifier });
                if (r && r.ok === false) throw new Error(r.error || 'worker error');
                return r;
            } catch (e) { lastErr = e; }
        }
        throw lastErr || new Error('headers: no worker');
    }
    // {adi_pb, identifier, dsid} -> { ok, code }. OFFLINE 2FA kodu (op:"2fa").
    // dsid = HESABIN gerçek DSID'si (string geçilir; büyük sayı JS int sorunu olmasın).
    async code({ adi_pb, identifier, dsid }, maxRetries = 3) {
        let lastErr;
        for (let i = 0; i < maxRetries; i++) {
            const w = this.pick();
            if (!w) { lastErr = new Error('no healthy worker'); await sleep(100); continue; }
            try {
                const r = await w.request({ adi_pb, identifier, op: '2fa', dsid });
                if (r && r.ok === false) throw new Error(r.error || 'worker error');
                return r;
            } catch (e) { lastErr = e; }
        }
        throw lastErr || new Error('code: no worker');
    }
    status() {
        const healthy = this.workers.filter(w => w.healthy()).length;
        return { size: this.workers.length, healthy, unhealthy: this.workers.length - healthy };
    }
    stop() { for (const w of this.workers) w.stop(); }
}

// ---- Provisioning: a fresh one-shot worker per CreateSession ----
let provSeq = 0;
function runProvisionWorker() {
    // Start a fresh adi-serve --provision process, wait for READY, connect.
    const port = PROVISION_BASE_PORT + (provSeq++ % 200);
    const proc = spawn(ADI_SERVE, ['--provision', `${WORKER_HOST}:${port}`, ADI_BINARY],
        { stdio: ['ignore', 'pipe', 'inherit'] });
    const state = { proc, port, sock: null, buf: '', queue: [] };
    const readyP = new Promise((resolve, reject) => {
        let out = ''; let settled = false;
        const to = setTimeout(() => { if (!settled) { settled = true; reject(new Error('provision worker boot timeout')); } }, 30000);
        proc.stdout.on('data', d => {
            out += d.toString();
            if (!settled && out.includes('READY')) {
                settled = true; clearTimeout(to);
                const sock = net.connect(port, WORKER_HOST, () => resolve(sock));
                sock.setNoDelay(true);
                sock.on('data', dd => {
                    state.buf += dd.toString(); let nl;
                    while ((nl = state.buf.indexOf('\n')) >= 0) {
                        const line = state.buf.slice(0, nl); state.buf = state.buf.slice(nl + 1);
                        const job = state.queue.shift(); if (!job) continue;
                        clearTimeout(job.timer);
                        try { job.resolve(JSON.parse(line)); } catch (e) { job.reject(new Error('prov bad json')); }
                    }
                });
                sock.on('error', e => reject(e));
                state.sock = sock;
            }
        });
        proc.on('exit', (c, s) => { if (!settled) { settled = true; clearTimeout(to); reject(new Error(`provision worker exited code=${c} sig=${s}`)); } });
        proc.on('error', reject);
    });
    function send(obj, timeoutMs = 15000) {
        return new Promise((resolve, reject) => {
            if (!state.sock) return reject(new Error('provision socket closed'));
            const timer = setTimeout(() => reject(new Error('provision op timeout')), timeoutMs);
            state.queue.push({ resolve, reject, timer });
            state.sock.write(JSON.stringify(obj) + '\n');
        });
    }
    function close() { try { state.sock && state.sock.destroy(); } catch (_) {} try { proc.kill('SIGTERM'); } catch (_) {} }
    return { readyP, send, close };
}

module.exports = { Pool, runProvisionWorker, ADI_SERVE, ADI_BINARY };
