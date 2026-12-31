# Entanglement

Entanglement is a Rust daemon and command line tool that runs signed plugins on
your own computers and lets paired computers do work for each other. A plugin
declares what it needs, the daemon grants nothing else, and two devices pair with a
6-digit code. There is no account and no central server; public relay servers can
help with connections, see [Transports](#how-it-works).

**Pre-release.** No version is published. The code builds and is tested on Linux;
see [Status](#status) before you rely on it.

## How it works

- **One daemon per device.** `entangled` runs the plugins, `entangle` controls it
  over a Unix socket. Each device has its own Ed25519 identity.
- **Signed plugins.** Most plugins are WebAssembly components, some are native
  programs. The daemon loads a plugin only if its publisher's key is in your keyring.
- **Tiers and capabilities.** Tier 1 is pure computation, tier 5 is a native program.
  A plugin gets only what its manifest declares, such as storage or network access.
  Loading it grants all of that without a question, unless your configuration denies
  it, so read the manifest first. Native plugins run in an operating system sandbox
  and reach only the hosts that they were granted, unless you set `[security]
  allow_unsandboxed_native = true` on a host that cannot enforce this.
- **Revoking access.** `entangle perms revoke` takes a capability away from a loaded
  plugin. For a wasm plugin, network access ends at once, also in a running call, and
  storage from the next call on. A native plugin is refused from its next call on; a
  call that already runs keeps its access. The plugin has the capability again after it
  is loaded again; `[security] deny_capabilities` takes it away permanently.
- **Paired devices.** Only devices that you paired can give work to yours, and each
  request carries a capability token that your device issued.
- **Transports.** `local` (the LAN), `tailscale` (a tailnet you already have) and
  `iroh` (QUIC to a configured address). `entangle init` asks whether the device will
  talk to other devices; the default answer is no and turns on no transport.
  `entangle init --non-interactive` turns on `local`, and so does
  `entangle config set mesh.local.enabled true` followed by a restart of the daemon. A
  daemon without a configuration file uses no transport.
- **Public relays.** With `iroh` turned on, the daemon uses the public relay servers of
  the company behind iroh by default; you can name your own or turn relays off.
  `entangle pair` uses the same relays as the daemon, and none while `iroh` is off.
  `entangle pair --manual` uses no network.

## Install

Building from source works today. It needs Rust 1.91 or newer:

```bash
git clone https://github.com/thekozugroup/Entanglement
cd Entanglement
./scripts/bootstrap.sh          # --dry-run shows what it would do
```

The script checks the toolchain, offers to add the `wasm32-wasip2` target, installs
`entangle` and `entangled`, and creates an identity if there is none. It does not use
`sudo`.

With Docker instead (see [`docker/README.md`](./docker/README.md)), `entangle init`
runs once before the first start. It creates the identity and a configuration with
the LAN transport:

```bash
docker compose -f docker/docker-compose.yml build
docker compose -f docker/docker-compose.yml run --rm --entrypoint entangle entangled init --non-interactive
docker compose -f docker/docker-compose.yml up
```

Without a configuration the container and the systemd unit start too, but the daemon
uses no transport. Pairing is a separate step, see
[First steps](#first-steps); run the `entangle` command in the container. On Docker
Desktop for macOS, discovery in the container does not reach the LAN; run `entangled`
outside Docker there.

`scripts/install.sh` and Homebrew install a published release, so they do not work
yet. All install paths: [`docs/install.md`](./docs/install.md).

## First steps

Run these in the checkout. The first command builds, signs, loads and calls a sample
plugin, and needs no running daemon:

```bash
entangle quickstart
```

To keep a plugin loaded, start the daemon in one terminal:

```bash
entangled run
```

and use it from another:

```bash
entangle plugins available
entangle plugins install json-query
entangle plugins invoke json-query --input '{"query":"hello","data":{"hello":"world"}}'
entangle doctor
```

To pair a second device, run `entangle pair --print-code` on one device and
`entangle pair <code>` on the other, and compare the fingerprints.
[`docs/tutorial.md`](./docs/tutorial.md) is a longer tour with the output of each
step.

## Commands

`entangle --help` lists all of them.

| Command | Purpose |
|---|---|
| `entangle init`, `doctor` | Create the identity and the configuration; check the installation |
| `entangle config get\|set\|unset\|validate\|reload` | Read and change `config.toml` |
| `entangle plugins new\|build\|verify\|publish` | Write, package, check and publish a plugin |
| `entangle plugins install\|load\|list\|invoke\|unload` | Install and use plugins |
| `entangle keyring list\|add\|remove` | Publishers whose plugins may load |
| `entangle trust revoke\|lift` | Stop everything signed with a publisher key on this node; end that |
| `entangle perms list\|revoke` | What a loaded plugin may do |
| `entangle security set-max-tier <N>` | Highest tier that may load |
| `entangle pair`, `entangle peers list\|remove` | Pair devices, end a pairing |
| `entangle compute dispatch\|stream` | Run a task or a streaming plugin on a paired device; `dispatch` can run the task on this device too, if it has the plugin |
| `entangle image dehaze` | Process photos on this machine and on paired ones |
| `entangle agent run <agent>` | Run claude-code, codex or opencode with its MCP tools behind a gateway |
| `entangle backup`, `entangle restore` | Encrypted copy of the identity, the keyrings and the pairings; not of publisher keys or plugins |
| `entangle logs`, `trace task`, `metrics`, `diag mesh` | See what the daemon does |

## Plugins in this repository

[`plugins/`](./plugins/) has 14 plugins:

| Kind | Plugins |
|---|---|
| Data and text | `compress`, `csv-stats`, `json-query`, `markdown-html`, `qr-encode` |
| Images | `image-dehaze`, `image-resize` |
| Streaming | `stream-lines` |
| Comparing results of replicated tasks | `metric-bleu-4`, `metric-embedding-cosine`, `metric-image-ssim`, `metric-logprob-kl`, `metric-numerical-l2-relative` |
| Native | `docker` (a fixed set of container operations for agents) |

[`examples/`](./examples/) has `hello-world`, `hash-it` and `native-echo`.
[`docs/plugin-authoring.md`](./docs/plugin-authoring.md) explains how to write one.

## Status

**Works:** the commands above; plugins on one device; pairing; tasks and streams on
paired devices over the LAN, a tailnet or a configured address; replicated tasks with
compared results; sandboxed native plugins on Linux; the MCP gateway for agents.

**Limits:**

- Tests with two nodes ran on one Linux machine, not on separate devices. The macOS
  and ARM test jobs have not run on this branch.
- The agent sandbox was not tried with a full session of a real agent. MCP servers run
  outside it. On macOS it is off unless you give `--require-sandbox`, and an agent can
  go around it. Do not use it as a boundary for an agent that you do not trust.
- Over `iroh`, a device cannot be found by its key. Two devices that both use relays
  learn each other's address when they pair; otherwise you copy it by hand. Two devices
  that are both behind a router need a relay, a forwarded UDP port or a tailnet.
- A task runs only on a device that has loaded the plugin; nothing sends plugins to other
  devices. The bandwidth of the network is not measured; the round-trip time is, and it
  counts when a device is chosen.
- Windows is not supported except through WSL2, which is not tested.

**Not built yet**, among others: `entangle upgrade`, a review of the capabilities when a
plugin is first installed, revocations of publisher keys that reach other devices by
themselves (today you carry them over as a signed file), sharing a language model with
paired devices, and attestation by hardware.

[`STATUS.md`](./STATUS.md) has the test results, the limits by area and the full list
of what is missing.

## More documentation

- [`docs/operations.md`](./docs/operations.md): configuration, transports, errors
- [`docs/agents.md`](./docs/agents.md): agents and the gateway
- [`docs/architecture.md`](./docs/architecture.md): the specification; it also
  describes parts that are not built
- [`SECURITY.md`](./SECURITY.md): reporting a vulnerability, threat model
- [`CONTRIBUTING.md`](./CONTRIBUTING.md), [`CHANGELOG.md`](./CHANGELOG.md)

## License

Apache-2.0, see [`LICENSE`](./LICENSE). Entanglement is built on Wasmtime and the
WASI 0.2 component model, iroh and biscuit-auth. Denying by default follows the work
of the capability security community, such as the E language and Genode.
