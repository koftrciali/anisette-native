# syntax=docker/dockerfile:1

# --- 1) build the native C++ worker (adi-serve) ---
# Portable x86-64 (NO -march=native: don't pin it to the CI runner's CPU).
FROM debian:bookworm-slim AS build-native
RUN apt-get update && apt-get install -y --no-install-recommends \
        cmake g++ make ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY native/ ./native/
RUN cmake -S native -B native/build-release -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_CXX_FLAGS_RELEASE="-O3 -DNDEBUG" \
    && cmake --build native/build-release -j "$(nproc)" --target adi-serve

# --- 2) lb dependencies (prod) ---
FROM node:20-bookworm-slim AS build-lb
WORKDIR /app/lb
COPY lb/package.json lb/package-lock.json ./
RUN npm ci --omit=dev
COPY lb/ ./

# --- 3) fetch CoreADI at build time ---
# The proprietary Apple binary is never committed to git and never copied from the
# build context. By default it is downloaded from the same place anisette-server-rs
# uses — the author's download page, which serves the binary through its empty POST
# form (https://sharebin.eu/files/CoreADI.x86_64) — and its SHA-256 is verified; if the
# hash does not match, `sha256sum --check` fails and the WHOLE BUILD STOPS (a hash
# mismatch means the binary is wrong/tampered — do not ship it). Pass
# --build-arg COREADI_URL=  (empty) to build WITHOUT CoreADI, e.g. for the public GHCR
# image, and mount the binary at runtime instead. curl stays in this throwaway stage.
FROM debian:bookworm-slim AS coreadi
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /out
COPY native/assets/local/README.md ./
ARG COREADI_URL=https://sharebin.eu/files/CoreADI.x86_64
ARG COREADI_SHA256=4b6b320f08edcf5d65ed1141399b76a8d9323fee2045c577c5d2f30f35a5dae1
RUN if [ -n "$COREADI_URL" ]; then \
        echo "Fetching CoreADI from $COREADI_URL" && \
        curl --disable --fail --location --proto '=https' --proto-redir '=https' \
             --connect-timeout 30 --max-time 120 --max-filesize 3677696 --data '' \
             --output CoreADI-26.x86_64 "$COREADI_URL" && \
        echo "$COREADI_SHA256  CoreADI-26.x86_64" | sha256sum --check && \
        chmod 0644 CoreADI-26.x86_64 ; \
    else \
        echo "No COREADI_URL: CoreADI not baked in — mount it at runtime." ; \
    fi

# --- 4) runtime: node + adi-serve; the LB spawns native workers as child processes ---
FROM node:20-bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
        libstdc++6 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app/lb
COPY --from=build-lb      /app/lb                              /app/lb
COPY --from=build-native  /src/native/build-release/adi-serve  /app/native/build-release/adi-serve
# CoreADI (README always; the binary only if COREADI_URL was given at build time).
COPY --from=coreadi       /out/                                /app/native/assets/local/
ENV NODE_ENV=production \
    PORT=7009 \
    POOL_SIZE=8 \
    ADI_SERVE=/app/native/build-release/adi-serve \
    ADI_BINARY=/app/native/assets/local/CoreADI-26.x86_64 \
    DB_PATH=/data/anisette.db
EXPOSE 7009
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "require('http').get('http://127.0.0.1:'+(process.env.PORT||7009)+'/health',r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"
CMD ["node", "index.js"]
