# hash-it

A minimal pure-compute Entanglement plugin: returns the BLAKE3 hex hash of its input bytes.

Tier 2, zero declared capabilities. Pairs with the [hello-world](../hello-world/) example to show
how tier and capability interact in `entangle.toml`.

## Build and run

```bash
entangle init                          # once: creates your key
entangled run                          # in a second terminal; leave it running
cargo xtask hash-it build              # prints your public key and fingerprint
entangle keyring add <public_key_hex> --name self
entangle plugins load examples/hash-it/dist
entangle plugins invoke <fingerprint>/hash-it@0.1.0 --input "hello"
# → ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f
```

## Files

- `src/lib.rs` — 6 lines of plugin logic
- `entangle.toml` — tier-2 manifest, zero capabilities
- `dist/` — produced by `cargo xtask hash-it build` (gitignored when empty)
