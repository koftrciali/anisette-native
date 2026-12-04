# anisette-native

Anisette server that runs Apple's macOS **CoreADI** natively on Linux (no emulation),
with a C++ worker pool and a load balancer.

> ⚠️ **Status / provenance.** Large parts of this repository were generated with an
> AI assistant and are **meant to be reviewed and rewritten properly by humans**
> before production use (see [TODO](TODO.md)). The cryptography is **not** reimplemented
> — Apple's own ADI code executes natively; this project only provides the in-process
> Mach-O loader and the OS/XPC imports that code needs.

## Background

The first way to run an anisette server used Apple's **Android** ADI libraries, as in
[Dadoum/anisette-v3-server](https://github.com/Dadoum/anisette-v3-server). Apple then
added server-side checks (see
[Dadoum/anisette-v3-server#61](https://github.com/Dadoum/anisette-v3-server/issues/61))
that made the Android anisette no longer sufficient — using **macOS**'s anisette became
required. macOS ADI was in turn run under a **Unicorn CPU emulator**, which is slow.

This project is built to get anisette headers **without emulation, at high throughput**:
the host and the pinned macOS ADI binary are both `x86_64`, so instead of emulating, it
maps the Mach-O into the current process (`mmap(MAP_FIXED)` at its `vmaddr`s), binds its
imports to C++ implementations of the few OS/XPC/CoreFoundation functions `adid` uses,
and calls its entry point natively. Apple's crypto runs unchanged — only ~**1.3 ms** per
header, roughly **300× faster** than the Unicorn backend, with byte-identical output.

## Quick start

Pull the pre-built image from GitHub's container registry and run it — CoreADI is already
inside the image, so there is nothing else to download or mount:

```sh
docker run -d --name anisette -p 7009:7009 -v anisette-data:/data \
  ghcr.io/koftrciali/anisette-native:latest

curl -s http://127.0.0.1:7009/health     # {"status":"ready","size":8,...}
```

Then:

- `GET /CreateSession` → provisions a fresh macOS device via Apple, returns
  `{ SessionID, adi_pb, Device }`.
- `GET /Session/:id` → anisette headers for that session
  (`X-Apple-I-MD`, `X-Apple-I-MD-M`, `X-Apple-I-MD-RINFO`, `X-Mme-Device-Id`, …).
- `GET /health` → pool status.

## Docker

One image builds the native worker **and** the load balancer and runs both (the LB
spawns `adi-serve` workers as child processes).

**Build it locally** — the build downloads **CoreADI** from the same place
[`anisette-server-rs`](https://github.com/fdkevin0/anisette-server-rs) uses (the author's
download page) and **verifies its SHA-256**; on a hash mismatch the build stops. No mount
needed:

```sh
docker build -f docker/Dockerfile -t anisette-native .
docker run -d --name anisette -p 7009:7009 -v anisette-data:/data anisette-native
```

Point the build at your own copy with `--build-arg COREADI_URL=<url>` (SHA-256 still
enforced), or `--build-arg COREADI_URL=` to build **without** CoreADI and mount it at
runtime. `POOL_SIZE` defaults to 8; override with `-e POOL_SIZE=24`.

The **pre-built GHCR images** (published on every push, see
[`.github/workflows/docker.yml`](.github/workflows/docker.yml)) are built the same way —
CoreADI is downloaded at build time and baked in — so `docker run` needs no mount.

### The `/data` volume

`-v anisette-data:/data` is a Docker **named volume** holding the SQLite session store
(`/data/anisette.db`, i.e. the provisioned devices). Docker **creates it automatically**
the first time you run with that name — you don't have to make it first. It persists
across `docker stop`/`rm` and image upgrades, so provisioned sessions survive restarts.

```sh
docker volume create anisette-data     # optional: create it up front
docker volume inspect anisette-data    # where it lives on disk, etc.
docker volume rm anisette-data         # delete it (wipes all stored sessions)
```

Prefer a host folder? Use a bind mount — `-v /srv/anisette:/data`. Drop `-v` entirely and
sessions live only inside the container (lost when it is removed).

## Architecture

```
                 ┌──────────────────────── load balancer (Node) ────────────────────────┐
  HTTP client ──▶│  /CreateSession   (provisioning)      /Session/:id   (signing, hot)   │
                 │        │  Apple HTTPS (gsa.apple.com)         │  socket (line-JSON)     │
                 │        ▼  lookup/start/finish                 ▼                         │
                 │  fresh  adi-serve --provision         C++ worker pool  (adi-serve ×N)  │
                 │  (start→cpim, finish→adi_pb)          round-robin + least-inflight,    │
                 │  one-shot, random host_uuid           health, crash-respawn            │
                 └───────────────────────────────────────────────────────────────────────┘
```

- **Apple network traffic is handled by the load balancer**, not the C++ workers.
  Signing (`request_otp`) is fully local. Provisioning does the Apple HTTPS dance in Node
  and relays `spim/cpim/ptm/tk` to a C++ worker over a socket.
- **One C++ process = one `Machine`** (`MAP_FIXED`, so only one guest per process).
  Concurrency comes from running **N worker processes**.
- A booted worker is checkpointed once (device-less), then serves any device by restoring
  the checkpoint + swapping the in-memory filesystem (`switch_device`).

```
native/   C++17 in-process Mach-O loader + ADI runtime + `adi-serve` worker
          (include/ src/ tests/ CMakeLists.txt; PROTOCOL.md = worker wire protocol).
lb/       Node load balancer: index.js (routes), cpp-pool.js (C++ worker pool),
          anisetteMaker.js (Apple provisioning HTTPS).
docker/   Dockerfile — single image that builds native + lb and runs both.
```

## Performance

Measured on a 24-core machine, single Node LB, `POOL_SIZE=24`:

- **~1,500 req/s** sustained for `/Session` signing (Node I/O-bound; ~750 req/s per
  worker, ~1.3 ms CPU each).
- No memory growth over 5,000+ signs (RSS flat ~45 MB/worker, fd count flat).
- Scales further by running multiple LB processes (e.g. Node `cluster`) or more hosts.

Verified end-to-end: a session provisioned through `/CreateSession` yields `/Session`
headers that match the Unicorn reference (`anisette-server-rs`) byte-for-byte
(`X-Apple-I-MD-M`, `X-Apple-I-MD-RINFO = 67437824`).

## Build from source (development)

Not needed to just run it — use Docker above. To hack on the code:

```sh
# 1) native worker — needs cmake >= 3.16 and a C++17 compiler; no third-party libs
cd native
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_CXX_FLAGS_RELEASE="-O3 -DNDEBUG -march=native"
cmake --build build-release -j        # -> build-release/adi-serve (+ adi-otp CLI)
ctest --test-dir build-release        # unit tests

# 2) load balancer — needs Node >= 18
cd ../lb && npm install
POOL_SIZE=24 PORT=7009 node index.js
```

Put the CoreADI Mach-O at `native/assets/local/CoreADI-26.x86_64` (required to run, not
to compile). The LB resolves worker paths relative to the repo by default, so a source
build + `npm install` runs with no extra configuration. `-march=native` tunes for the
build host — drop it for a portable binary.

### Configuration (env)

| var | default | meaning |
|---|---|---|
| `PORT` | 7009 | LB HTTP port |
| `POOL_SIZE` | 8 | number of persistent signing workers (≈ CPU cores) |
| `ADI_SERVE` | `../native/build-release/adi-serve` | worker binary |
| `ADI_BINARY` | `../native/assets/local/CoreADI-26.x86_64` | CoreADI Mach-O |
| `WORKER_BASE_PORT` | 8100 | signing worker ports |
| `PROVISION_BASE_PORT` | 8600 | provisioning worker ports |
| `DB_PATH` | `./anisette.db` | SQLite session store |
| `LB_CLIENT_INFO` | iPhone combo | `X-MMe-Client-Info` override |

## References

This project stands on, and ports from, prior work:

- **[Dadoum/anisette-v3-server](https://github.com/Dadoum/anisette-v3-server)** — the
  v3 anisette protocol and the device-provisioning exchange this LB mirrors.
- **[fdkevin0/anisette-server-rs](https://github.com/fdkevin0/anisette-server-rs)** —
  the Rust + Unicorn backend whose ADI runtime/XPC/stubs/state this project ports to
  a native in-process loader.
- **[sacca97/os-findmy-e](https://github.com/sacca97/os-findmy-e)** — the
  `macOS-ADI-emulator` (`adi.py`/`stubs.py`) that established the ADI XPC/stubs contract.

## License

**GPL-2.0-only** (see [LICENSE](LICENSE)) — matching `anisette-server-rs`, from which
the runtime is derived.

Apple's CoreADI and adid binaries are not covered by this license and are not part of
this repository; do not redistribute them or an APK that bundles them (the debug build
embeds CoreADI).
