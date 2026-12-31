# Pre-built wasm components

Used by `tests/integrity_atc.rs` (spec §16 ATC-INT-1/-3/-5) so that the
`SemanticEquivalent` tests run the **real** stdlib metrics rather than a
stand-in, and by `tests/stream_atc.rs` (§16.5, ATC-INT-4/-6) so the streaming
end-to-end tests run a real `stream-plugin` component — all without requiring
the `wasm32-wasip2` target at test time.

| File | Source | Interface |
|---|---|---|
| `metric-bleu-4.wasm` | `plugins/metric-bleu-4/` | `entangle:integrity/metric@0.1.0` |
| `metric-numerical-l2-relative.wasm` | `plugins/metric-numerical-l2-relative/` | `entangle:integrity/metric@0.1.0` |
| `metric-embedding-cosine.wasm` | `plugins/metric-embedding-cosine/` | `entangle:integrity/metric@0.1.0` |
| `metric-image-ssim.wasm` | `plugins/metric-image-ssim/` | `entangle:integrity/metric@0.1.0` |
| `metric-logprob-kl.wasm` | `plugins/metric-logprob-kl/` | `entangle:integrity/metric@0.1.0` |
| `stream-lines.wasm` | `plugins/stream-lines/` | `entangle:plugin@0.1.0` world `stream-plugin` |

**Rebuild**: `bash build.sh` (from this directory or anywhere).

The build gives the same bytes in every checkout and with every
`CARGO_HOME`: `build.sh` sources
[`scripts/fixture-env.sh`](../../../../scripts/fixture-env.sh). CI compares the
files with a rebuild on x86_64 Linux; a build on another system is not compared.

The source of truth is the plugin directory; these blobs are reproducible from
it with the script above. They are unsigned: each test signs them with a
throwaway publisher key, exactly like the `hello-pong.wasm` host fixture.
