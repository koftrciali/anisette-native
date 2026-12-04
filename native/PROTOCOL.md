# adi-serve

`adi-serve <host:port> [CoreADI binary]` boots CoreADI once with an empty state and saves a checkpoint. It accepts TCP clients sequentially; each client may keep its connection open and send JSON objects one per line:

```json
{"adi_pb":"<base64>","identifier":"<base64 16-byte identifier>"}
```

Each request restores the checkpoint, loads that request's state and identifier, then returns one JSON line with `X-Apple-I-MD`, `X-Apple-I-MD-M`, and `X-Apple-I-MD-RINFO`. The server prints only its `READY host:port` line; header values are sent only to the connected client.

Provision a new device with `adi-serve --provision <host:port> [CoreADI binary]`. It creates a fresh host UUID, boots without a checkpoint, then accepts one client connection. Send `{"op":"start","spim":"<base64>"}` to receive `{"ok":true,"cpim":"<base64>"}`. On the same connection, send `{"op":"finish","ptm":"<base64>","tk":"<base64>","rinfo":<u64>,"identifier":"<base64 16-byte identifier>"}` to receive `{"ok":true,"adi_pb":"<base64>"}`. Provisioning errors return `{"ok":false,"error":"..."}`. The process exits after the finish command or when the client disconnects. State values are returned only to that client and are never logged.

Build and run the comparison loop:

```sh
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_FLAGS_RELEASE="-O3 -DNDEBUG -march=native"
cmake --build build-release -j4
node scripts/verify-server.js build-release/adi-serve 127.0.0.1:7011 /path/to/anisette-server-rs/target/release/examples/otp 10
```

The JavaScript starts `adi-serve`, calls `CREATE_SESSION_URL` (default `http://127.0.0.1:7009/CreateSession`) for each iteration, and compares all three returned headers with the Rust example. It prints only pass/fail status and header names on mismatch. Pass `0` iterations to keep running until interrupted. Set `CREATE_SESSION_URL` to use another CreateSession endpoint.
