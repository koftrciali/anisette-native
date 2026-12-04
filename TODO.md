# TODO / Roadmap

> Much of this repo is AI-generated scaffolding. The items below are the work that
> still needs **human** judgment before it should be trusted in production.

## P0 — human rewrite of AI-generated code
- [ ] Review and **rewrite the AI-generated code properly by hand**, with real tests
      and comments, especially the parts that touch guest memory:
  - [ ] `native/src/machine.cpp` — in-process Mach-O loader, `MAP_FIXED` mapping,
        checkpoint/restore of all writable regions.
  - [ ] `native/src/imports.cpp`, `stubs.cpp`, `xpc.cpp` — the OS/XPC import surface
        and the GOT addend-obfuscation trampoline.
  - [ ] `native/src/adi.cpp`, `state.cpp` — ADI wire ops, provisioning, `export_state`.
  - [ ] `lb/*.js` — the load balancer and worker pool.
- [ ] Audit every `unsafe`/raw-pointer path; fuzz the loader against malformed Mach-O.
- [ ] Replace the magic constants (REG_* addresses, opcodes, entry offset) with a
      documented, version-checked table tied to the binary SHA-256.

## P1 — API compatibility
- [ ] Implement full **v3 API** compatibility with
      [Dadoum/anisette-v3-server](https://github.com/Dadoum/anisette-v3-server):
  - [ ] `GET /v3/client_info`
  - [ ] `POST /v3/get_headers`  → `{ X-Apple-I-MD, X-Apple-I-MD-M, X-Apple-I-MD-RINFO }`
  - [ ] `GET /v3/provisioning_session` (WebSocket) — the GiveIdentifier /
        GiveStartProvisioningData / GiveEndProvisioningData / ProvisioningSuccess dance,
        backed by our C++ provision worker instead of Unicorn.
- [ ] Implement **v1 API** compatibility (the legacy single-endpoint anisette format)
      so existing v1 clients work unchanged.
- [ ] Keep the current `/CreateSession` + `/Session/:id` session API as a thin layer
      over the v3 primitives.

## P2 — dynamic worker pool (autoscaling)
- [ ] Make `POOL_SIZE` **dynamic**: start at a floor, grow the pool as concurrent
      in-flight requests rise, shrink it back when idle.
  - [ ] Config: `POOL_MIN`, `POOL_MAX`, scale-up threshold (queue depth / p95 latency),
        scale-down idle timeout, cooldown between scaling events.
  - [ ] Pre-warm new workers (boot + checkpoint) before adding them to rotation so a
        scale-up never adds a cold, slow worker to the hot path.
  - [ ] Graceful drain on scale-down: stop routing, let in-flight finish, then kill.

## P3 — deployment
- [ ] `docker/` single-container image: C++ build stage (cmake + g++ → `adi-serve`),
      copy the CoreADI asset in at build/run time, final stage runs `node lb/index.js`.
- [ ] `supervisor`/`systemd` unit that runs the LB (the LB already supervises its own
      workers, so no per-instance supervisor is needed anymore).
- [ ] Horizontal scale: multiple LB processes (Node `cluster`) sharing the SQLite/DB,
      or a shared session store (Postgres/Redis) across hosts.
- [ ] Metrics endpoint (Prometheus): req/s, per-worker latency, pool size, restarts.

## P4 — hardening
- [ ] Run workers under seccomp/landlock (they execute a proprietary blob).
- [ ] Rate-limit `/CreateSession` (Apple throttles provisioning; back off on 429/503).
- [ ] Persist and rotate provisioned sessions; health-check stale `adi_pb`.
