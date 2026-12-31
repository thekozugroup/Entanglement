# Entanglement

Entanglement is a Rust daemon and command line tool that runs signed plugins on
your own computers and lets paired computers do work for each other. A plugin
declares what it needs, the daemon grants nothing else, and two devices pair with a
6-digit code. There is no account and no central server.

**Pre-release.** No version is published. The code builds and is tested on Linux;
see [Status](#status) before you rely on it.

## How it works

- **One daemon per device.** `entangled` runs the plugins, `entangle` controls it
  over a Unix socket. Each device has its own Ed25519 identity.
- **Signed plugins.** Most plugins are WebAssembly components, some are native
  programs. The daemon loads a plugin only if its publisher's key is in your keyring.
- **Tiers and capabilities.** Tier 1 is pure computation, tier 5 is a native program.
  Storage, network and other access must be declared and granted, and you can revoke
  it while the plugin runs. Native plugins run in an operating system sandbox.
- **Paired devices.** Only devices that you paired can give work to yours, and each
  request carries a capability token that your device issued.
- **Transports.** `local` (the LAN, the default), `tailscale` (a tailnet you already
  have) and `iroh` (QUIC to a configured address). With `iroh` turned on, public relay
  servers of the company behind iroh are used by default; you can name your own or
  turn relays off.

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

With Docker instead: `docker compose -f docker/docker-compose.yml up --build` (see
[`docker/README.md`](./docker/README.md)).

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
[`docs/tutorial.md`](./docs/tutorial.md) is a longer tour; parts of it are older than
the present commands.

## Commands

`entangle --help` lists all of them.

| Command | Purpose |
|---|---|
| `entangle init`, `doctor` | Create the identity and the configuration; check the installation |
| `entangle config get\|set\|unset\|validate\|reload` | Read and change `config.toml` |
| `entangle plugins new\|build\|verify\|publish` | Write, package, check and publish a plugin |
| `entangle plugins install\|load\|list\|invoke\|unload` | Install and use plugins |
| `entangle keyring list\|add\|remove` | Publishers whose plugins may load |
| `entangle perms list\|revoke` | What a loaded plugin may do |
| `entangle security set-max-tier <N>` | Highest tier that may load |
| `entangle pair`, `entangle peers list\|remove` | Pair devices, end a pairing |
| `entangle compute dispatch\|stream` | Run a task or a streaming plugin on a paired device |
| `entangle image dehaze` | Process photos on this machine and on paired ones |
| `entangle agent run <agent>` | Run claude-code, codex or opencode with its MCP tools behind a gateway |
| `entangle backup`, `entangle restore` | Encrypted copy of the identity, keys and pairings |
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
- The agent sandbox does not restrict network access or local Unix sockets, and there
  is none on macOS. Do not use it as a boundary for an agent that you do not trust.
- Over `iroh`, addresses are copied by hand; a device cannot be found by its key.
- Placement does not consider how busy a device is, and a plugin must already be
  loaded on the device that is to run it.
- Windows is not supported except through WSL2, which is not tested.

**Not built yet**, among others: `entangle upgrade`, a consent step when a plugin is
installed, revocations that reach other devices, sharing a language model with paired
devices, and attestation by hardware.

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
