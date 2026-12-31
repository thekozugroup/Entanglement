# Hello-World Plugin — spec §9.3 walkthrough

The simplest possible Entanglement plugin: accepts a name as `Vec<u8>`, returns
`"Hello, <name>!"` as `Vec<u8>`, and logs one INFO message through the host
logging interface.

## Prerequisites

1. **The `entangle` and `entangled` programs**, installed from the clone:

   ```sh
   cargo install --locked --path crates/entangle-cli
   cargo install --locked --path crates/entangle-bin
   ```

2. **The WASM component target** for the pinned toolchain (`rust-toolchain.toml`
   names Rust 1.91.1). Run it inside the clone:

   ```sh
   rustup target add wasm32-wasip2
   ```

3. **An Entanglement identity key** — run the init command once:

   ```sh
   entangle init
   # writes ~/.entangle/identity.key (Ed25519 PEM)
   ```

## Build

From the workspace root:

```sh
entangle plugins build examples/hello-world
# optionally with another key: --key /path/to/identity.key
```

`cargo xtask hello-world build` does the same without an installed `entangle`; it
compiles the CLI from the clone first.

This command:

1. Compiles `examples/hello-world` for `wasm32-wasip2`.
2. Copies the artifact to `examples/hello-world/dist/plugin.wasm`.
3. Writes `dist/entangle.toml` with `[plugin] id = "<fingerprint>/hello-world@0.1.0"`.
4. Signs the artifact and that manifest with your identity key → `dist/plugin.wasm.sig`.
5. Packs these files and `provenance.json` into `dist/hello-world-0.1.0.tar.zst`, with
   its own signature next to it.

## Trust your own key

Add your public key to the local keyring. The build step prints the complete
command under "Next steps". It takes the public key (64 hex digits), not the
fingerprint (32 hex digits) that is part of the plugin id:

```sh
entangle keyring add <PUBLIC_KEY_HEX> --name self
```

## Load the plugin

Loaded plugins live in the daemon. Start it in a second terminal and leave it
running:

```sh
entangled run
```

Then:

```sh
entangle plugins load examples/hello-world/dist
# loaded <fingerprint>/hello-world@0.1.0
```

The daemon validates the manifest, verifies the signature, registers the plugin,
and instantiates it — emitting four lifecycle events on the bus:

1. `ManifestValidated`
2. `SignatureVerified`
3. `Registered`
4. `Loaded`

Without a daemon, one command loads the package and runs it:

```sh
entangle --allow-local compute dispatch hello-world \
  --plugin-dir examples/hello-world/dist --input world
```

## Verify it loaded

```sh
entangle plugins list
# <fingerprint>/hello-world@0.1.0
```

## Run the e2e integration test

The workspace integration test exercises the full pipeline in-process
(no daemon required). It compiles this example, so it needs the
`wasm32-wasip2` target, and it fails when the example does not build:

```sh
cargo test --locked -p entangle-runtime --test hello_world_e2e
```

It checks the plugin's answer (`Hello, release!`), the lifecycle events of
loading (`ManifestValidated`, `SignatureVerified`, `Registered`, `Loaded`) and
of each call (`Activated`, `Idled`), and `Unloaded` at the end.

## Invoke the plugin

While the daemon runs and the plugin is loaded you can call its `run` export:

```sh
entangle plugins invoke <fingerprint>/hello-world@0.1.0 --input "world"
# Hello, world!
```

`entangle plugins invoke hello-world` is enough while only one loaded plugin has
that name. Additional flags:

```sh
# Read input from a file instead of an inline string
entangle plugins invoke <id> --input-file /path/to/input.bin

# Override the default 30 s timeout (value is in milliseconds)
entangle plugins invoke <id> --input "world" --timeout-ms 5000
```

The invoke command:

1. Emits `Activated` on the lifecycle bus.
2. Calls the plugin's `run` export with the input bytes.
3. Emits `Idled` on the lifecycle bus.
4. Prints the output as text, or base64-encoded if it is not UTF-8.

Read the plugin's log line with `entangle logs hello-world`.
