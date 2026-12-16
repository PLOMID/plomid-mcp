# © 2026 PLOMID Technologies INDIA
# Licensed under the Apache License, Version 2.0.

# Builder image is pinned by tag; replace the tag with a digest for a fully
# reproducible build (docker buildx imagetools inspect rust:1.99-bookworm).
FROM rust:1.99-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY src ./src
RUN cargo build --release --locked --bin plomid-mcp

FROM debian:bookworm-slim
LABEL org.opencontainers.image.title="plomid-mcp" \
      org.opencontainers.image.description="PLOMID Model Context Protocol server" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/PLOMID/plomid-mcp" \
      org.opencontainers.image.vendor="PLOMID Technologies INDIA"
# ca-certificates provides the platform trust store used for verified database
# TLS; SSL_CERT_FILE can still point at a mounted private CA bundle.
RUN set -eux; \
    apt-get update; \
    apt-get install --no-install-recommends --yes ca-certificates; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd --system --gid 10001 plomid; \
    useradd --system --uid 10001 --gid plomid --home-dir /var/lib/plomid \
      --shell /usr/sbin/nologin plomid; \
    mkdir -p /var/lib/plomid; \
    chown plomid:plomid /var/lib/plomid
COPY --from=builder /build/target/release/plomid-mcp /usr/local/bin/plomid-mcp
RUN chmod 0755 /usr/local/bin/plomid-mcp
ENV NO_COLOR=1 \
    XDG_STATE_HOME=/var/lib/plomid
VOLUME ["/var/lib/plomid"]
WORKDIR /var/lib/plomid
USER plomid:plomid
# The default command is STDIO; HTTP deployments must pass `http` plus their
# TLS, config, and secret mounts. There is intentionally no HEALTHCHECK:
# the useful liveness probe is the HTTP /healthz endpoint, which STDIO mode
# does not serve.
ENTRYPOINT ["/usr/local/bin/plomid-mcp"]
