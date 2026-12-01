# Rebuild the reviewed hello-world package on an independent host

This check measures whether a host produces the same signed WASI package as the Ubuntu 22.04 and 24.04 builds of Entanglement commit `e618d002f4c9b2cea6ee64d98bd475f14dc23e32`. The outstanding packaging gate requires a build on macOS 14. A passing byte comparison establishes that the package matches. Independent records of the machine and operating system establish where it was built. [Frozen Linux results](../candidate-e618d002/pkg-linux-matrix/linux-matrix.json) · [Qualification rubric](../../rubric-v1.json)

## Run on the build host

Use a checkout of the review branch containing this directory and the reviewed commit in its local Git history. Install Git, a native Rust linker, Python 3.9 or later, Rust 1.91.1 with the `wasm32-wasip2` target, and OpenSSL 3. If OpenSSL 3 is installed outside the default executable search path, pass its full path with `--openssl`.

From the root of the checkout, choose a new output directory outside the checkout.

```sh
kit=docs/testing/production-review/evidence/external-package-check-e618d002
package_output="$PWD/../e618-host-package"
python3 "$kit/collect.py" --repo . --output "$package_output"
python3 "$kit/verify.py" "$package_output"
```

The collector builds the native packager from the reviewed source, builds the locked hello-world component, and signs the result with the project's public reproducibility fixture. Use a fresh compiler target for a clean native build. Cargo can use its existing dependency cache. The evidence directory contains a command log, a receipt, the package and its detached signature. Keep all four together for review.

## Verify a returned package

Copy the output directory to the reviewing computer and run `verify.py DIRECTORY`. It checks the exact bytes and verifies the Ed25519 signature over the binary SHA-256 digest using the published fixture public key. Verification runs offline and reads the two output files directly.

| File | Bytes | Expected SHA-256 |
|---|---:|---|
| `hello-world.tar.zst` | 20,909 | `37c4451c254ed267f5e492c7b966d1b975ce135eb5eaafcd503ef7324e276610` |
| `hello-world.tar.zst.sig` | 64 | `9619e150bc84ddf6f88cdb7430571c8a02c54f032ef3b871ef9aeca971d011ef` |

For a macOS submission, retain the independently attributable host inventory and the build log with the returned bytes. The fixture key is public and anyone can copy the reference package. The receipt's local OS fields alone cannot establish an independent build or qualify a physical machine.

## Observed control

On native x86-64 Debian 13, Rust 1.91.1 rebuilt the packager and guest. The collector reused native dependency artifacts from an earlier diagnostic build. Review of that first build found that a Cargo subcommand lookup could select a different installed packager on another machine. The final run used the absolute path of the executable Cargo had just built for version reporting, packaging, and signing. An independent reviewer checked the actual executable's digest and matched all three invocations to the log. The returned package and signature matched both retained Ubuntu results byte for byte. [Build receipt](debian-control/receipt.json) · [Command log](debian-control/build.log) · [Byte comparisons](qa/comparison.json) · [Independent review](qa/independent-debian-review.json)

The offline verifier accepted the original Ubuntu outputs and rejected a changed archive, a changed signature, a missing signature and a symlink in place of the archive. An unsuccessful OpenSSL invocation also produced failure. A separate Ed25519 implementation verified the Debian signature and rejected changed bytes. Python 3.10 and OpenSSL 3.0.2 replayed the archive check in the Ubuntu 22.04 userspace. The macOS 14 build remains outstanding. [Verifier controls](qa/upstream-verifier-controls.json) · [Independent signature checks](qa/debian-artifact-check.json) · [Ubuntu compatibility run](qa/jammy-verifier.json)
