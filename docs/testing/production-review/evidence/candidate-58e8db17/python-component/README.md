# Build a Python worker plugin

This Python guest takes a UTF-8 JSON sensor batch and returns its count, sum, minimum, maximum, nonce and host-reported plugin ID. Its manifest requests tier 1. It uses the same WIT world as the Rust catalog. [Guest](sensor.py) · [Manifest](entangle.toml)

From the repository root, build the WebAssembly component using Python 3 and the Bytecode Alliance toolchain.

```sh
guest=docs/testing/production-review/evidence/candidate-58e8db17/python-component
build_dir=$(mktemp -d)
python3 -m venv "$build_dir/venv"
"$build_dir/venv/bin/pip" install 'componentize-py==0.25.1'
"$build_dir/venv/bin/componentize-py" -d crates/entangle-wit/wit -w plugin \
  componentize -p "$guest" sensor -o "$build_dir/sensor.wasm"
```

In an initialized publisher profile, use the ordinary plugin CLI to sign the artifact.

```sh
entangle plugins build "$guest" --wasm "$build_dir/sensor.wasm" --out "$build_dir/signed"
```

On a paired worker, verify the publisher's public key, add it to the worker keyring and load the signed directory. Submit a batch with a fresh nonce, the signed plugin ID and the worker's identity in the trusted-executor allowlist. [Pairing and dispatch](../../../../../operations.md)

The recorded Linux run verified the compiler wheel against PyPI, signed the component and submitted six integer observations. The paired worker rejected the initial load because its keyring lacked the publisher. After publisher trust was granted, the worker returned the exact six-sample aggregate, preserved the UTF-8 series and nonce, and reported the expected plugin ID. The worker's invocation counter increased by one while the coordinator's stayed fixed. A separate call passed a boolean in the readings array and received the guest's typed invalid-input error. [Compiler digest](toolchain.json) · [Build receipt](../python-guest-build.json) · [Two-daemon result](result.json)
