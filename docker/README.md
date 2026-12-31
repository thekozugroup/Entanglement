# Docker

This directory contains the `entangled` daemon container build. See spec §9.1 for
the rationale: Docker is the recommended Linux server install path.

For the full operator runbook (config schema, permissions, health checks,
error codes, backup/restore, troubleshooting), see
[`../docs/operations.md`](../docs/operations.md).

## Build the image

Run from the **repository root** (the build context must include `crates/` and `Cargo.lock`):

```bash
docker build -f docker/Dockerfile -t localhost/entangle:dev .
```

The name starts with `localhost/` so that Docker never looks for it in a public
registry.

Both base images are pinned by digest. The builder stage (`rust:1.91.1-slim-trixie`) and the runtime stage
(`debian:trixie-slim`) must stay on the same Debian release: a binary linked
against a newer glibc than the runtime has does not start. The build ends by
running `entangle --version` and `entangled --version` as the runtime user, so
such a mismatch fails the build.

## Run the daemon

On a new volume, write the identity, the keyring and `config.toml` first. The
daemon reads its configuration when it starts, and without a `config.toml` it
runs without a mesh transport:

```bash
docker run --rm \
  --pull=never \
  -v ent:/var/lib/entangle \
  --entrypoint entangle \
  localhost/entangle:dev init --non-interactive
```

Then start the daemon:

```bash
docker run -d \
  --name entangled \
  --pull=never \
  -v ent:/var/lib/entangle \
  localhost/entangle:dev
```

The daemon resolves its socket from `$HOME/.entangle/sock` (no config-dir flag;
see `crates/entangle-bin/src/config.rs`), and the image sets `HOME=/var/lib/entangle`,
so inside the container the socket is at `/var/lib/entangle/.entangle/sock`. The
image exposes no ports.

This command uses Docker's bridge network, which mDNS does not cross: the
container finds no other node on the LAN. For that, add `--network host`, as
`docker-compose.yml` does.

Config, identity, keyring, and peer allowlist live under the same
`/var/lib/entangle/.entangle/` directory (`config.toml`, `identity.key`,
`keyring.toml`, `peers.toml`) — all inside the `ent` volume, so they survive
container recreation. See [`../docs/operations.md`](../docs/operations.md) for
the full config schema and file layout.

## docker-compose (local dev)

```bash
docker compose -f docker/docker-compose.yml build
# Before the first start: identity, keyring and config.toml in the volume
docker compose -f docker/docker-compose.yml run --rm --entrypoint entangle entangled init --non-interactive
docker compose -f docker/docker-compose.yml up
```

## mDNS / network_mode: host

`docker-compose.yml` sets `network_mode: host` so the `entangled` daemon can
participate in `mesh.local` mDNS discovery on the LAN.

**Linux hosts**: this works as intended — the daemon binds directly to the host
network interface and mDNS multicast packets reach the physical LAN.

**Mac + Docker Desktop**: `network_mode: host` does NOT bridge to the macOS
network stack. Docker Desktop runs inside a lightweight Linux VM, so "host" means
the VM's network, not your Mac's. mDNS discovery will not reach your LAN.
Workaround options:
- Use a Linux VM or bare-metal Linux for testing mDNS-dependent scenarios.
- Or run `entangled` natively (outside Docker) on macOS for local development.

## Health check

The container ships a `HEALTHCHECK` (and `docker-compose.yml` a matching
`healthcheck`) that runs `entangled status`. Unlike `entangle doctor` — which
only *warns* on daemon unreachability and exits 0 — `entangled status` connects
to the Unix socket and round-trips a `version` RPC, so a hung or dead daemon is
reported as **unhealthy**. Both the `Dockerfile` `HEALTHCHECK` and the compose
`healthcheck` use the same parameters: `interval=60s`, `timeout=10s`,
`start_period=10s`, `retries=3`.

## Container hardening (docker-compose)

`docker-compose.yml` runs the container with:

- `read_only: true` — the root filesystem is immutable; the daemon only ever
  writes under `$HOME` (`/var/lib/entangle`, the `entangle-data` named volume).
- `cap_drop: [ALL]` — no Linux capabilities are retained; the daemon binds a
  Unix socket inside its own volume and needs none.
- `security_opt: [no-new-privileges:true]` — the process can never gain
  privileges beyond what it starts with.
- `tmpfs: /tmp:rw,nosuid,nodev,size=16m` — a small writable scratch area for
  anything that expects a real `/tmp`, backed by memory rather than disk.

The image itself also drops to a non-root `entangle` user (`USER entangle` in
the `Dockerfile`) with the data directory created `chmod 700`.

## Running as a systemd service (bare metal)

For a non-Docker Linux install, use the hardened unit at
[`packaging/entangled.service`](../packaging/entangled.service). It sets
`User=entangle`, `Environment=HOME=/var/lib/entangle` (required — the daemon
resolves `$HOME/.entangle`; there is no config-dir flag), `StateDirectory=entangle`,
`Restart=on-failure`, and a full sandbox (`ProtectSystem=strict`, `ProtectHome`,
`PrivateTmp`, dropped capabilities, …). Install steps are in the unit's header
comment.

## Phase-1 caveats

- The image declares no ports (no `EXPOSE`). The daemon serves RPC only on its
  Unix-domain socket (`$HOME/.entangle/sock`). Configured mesh transports and
  the metrics endpoint use the network: `local` uses mDNS, and one UDP port once
  a peer is paired; `iroh`, `tailscale` and `[metrics] enabled = true` each open
  a port.
- Single-binary mode only: `entangle` CLI is baked in but must exec inside the container.
- The daemon runs as a non-root `entangle` system user; the data directory is `chmod 700`.

## Verifying without building

```bash
docker --version   # confirm Docker is installed
# Full build is exercised by CI (too slow for local iter verification).
```
