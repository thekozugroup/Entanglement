# Multi-stage build for entangled daemon + entangle CLI.
# See docs/architecture.md §9.1.
#
# Build context is the repository ROOT (see docker/README.md):
#   docker build -f docker/Dockerfile .

# Both stages must use the same Debian release. A binary linked against a newer
# glibc than the runtime has does not start. The Rust version is the one in
# rust-toolchain.toml. scripts/tests/test_container.py checks both. A tag can be
# moved to another image, so the digest decides which image is used; Dependabot
# updates it.
FROM rust:1.91.1-slim-trixie@sha256:f75071363e7f4771769d4cf81b1b7b290e607f4d4459e8731f6abdcee9982dc8 AS builder
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev ca-certificates && \
    rm -rf /var/lib/apt/lists/*
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY .cargo .cargo
COPY crates crates
COPY tools tools
# --locked pins to the committed Cargo.lock so the image is reproducible and a
# drifting registry cannot silently change the resolved dependency graph.
RUN cargo build --release --workspace --bins --locked

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --system --user-group --home /var/lib/entangle entangle && \
    mkdir -p /var/lib/entangle && \
    chown entangle:entangle /var/lib/entangle && \
    chmod 700 /var/lib/entangle
COPY --from=builder --chmod=0755 /build/target/release/entangled /usr/local/bin/entangled
COPY --from=builder --chmod=0755 /build/target/release/entangle  /usr/local/bin/entangle
USER entangle
# The daemon resolves its config/socket from $HOME/.entangle (no config-dir
# flag; see crates/entangle-bin/src/config.rs), so HOME must be set.
ENV HOME=/var/lib/entangle
# Fail the build, not the first start, when a binary cannot run in this image as
# this user.
RUN /usr/local/bin/entangled --version && /usr/local/bin/entangle --version
# Phase 1: the daemon listens ONLY on a Unix-domain socket at
# $HOME/.entangle/sock — there is no TCP listener, so nothing is EXPOSEd.
# `entangled status` connects to that socket and round-trips a `version` RPC,
# exiting non-zero if the daemon is unreachable or hung.
HEALTHCHECK --interval=60s --timeout=10s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/entangled", "status"]
ENTRYPOINT ["/usr/local/bin/entangled"]
CMD ["run"]
