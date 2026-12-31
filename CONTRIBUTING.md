# Contributing to Entanglement

Entanglement is a tiny Rust runtime that turns the devices you own into one cooperative compute fabric. Every contribution should reference a section of [`docs/architecture.md`](docs/architecture.md) — the spec is the source of truth for behavior.

## Local dev setup

Prerequisites:
- Rust 1.91 or newer (pinned via `rust-toolchain.toml`).
- `wasm32-wasip2` target: `rustup target add wasm32-wasip2`.
- macOS, Linux (tier-1), or Windows + WSL2.

```bash
git clone https://github.com/thekozugroup/Entanglement
cd Entanglement
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
python3 scripts/check-links.py   # links and anchors in Markdown files; `git add` new files first
```

## Building example plugins

```bash
cargo xtask hello-world build       # builds the hello-world wasm + signs it
cargo xtask hash-it build           # builds the hash-it wasm + signs it
```

Both require `~/.entangle/identity.key` (run `entangle init --non-interactive` first).

## Running the daemon locally

```bash
cargo run --release -p entangle-bin -- run
# In another terminal:
cargo run --release -p entangle-cli -- doctor
cargo run --release -p entangle-cli -- plugins list
```

`--allow-local` runs one plugin command in an in-process kernel instead of the
daemon. That kernel ends with the command, so nothing stays loaded.

`cargo test` skips the tests that need multicast. On Linux this script runs
them in a network namespace of their own; it needs
[cargo-nextest](https://nexte.st), and root or unprivileged user namespaces:

```bash
scripts/ci/multicast-tests.sh
```

## §16 acceptance tests

Every spec change adds an ATC ID and a test. The test name maps to the ATC ID (lowercased, hyphen → underscore): `ATC-MAN-1` → `fn atc_man_1_<slug>`. The matrix runner in `crates/entangle-atc-matrix/tests/matrix.rs` finds them by name and fails when an ID of the spec has no running test.

## Code review

PRs need 1 maintainer approval (per spec §12.1 role policy). Tier-5 / signing / cross-node changes need security-lead co-sign. Conventional Commits encouraged but not required. Sign your commits (`git commit -S`) where possible.

## Style

- `#![forbid(unsafe_code)]` is the default for library crates. `unsafe` exists in `entangle-sandbox`, `entangle-aot`, `entangle-sdk` and one function of `entangle-cli`; anywhere else it requires security-lead approval. Every `unsafe` block needs a `SAFETY` comment.
- Every public item gets a `///` doc comment. `cargo doc --workspace --no-deps` must pass with `RUSTDOCFLAGS='-D warnings'`.
- Use the existing `entangle-observability` crate for tracing setup; don't construct your own subscriber.
- Capability surfaces, error codes, and ATC IDs follow the spec — don't invent new ones without spec changes.

## Testing patterns

- Unit tests in `src/<mod>.rs` `#[cfg(test)]`. Integration tests in `tests/<scenario>.rs`.
- Tests set their own `HOME` and environment for the programs they start, and do not use the real home directory. A test that must change its own process's environment gets its own test program.
- Prefer committed, pre-built components (e.g. `crates/entangle-host/tests/fixtures/hello-pong.wasm`) in tests. Some tests check the build itself and need the `wasm32-wasip2` target, and a few also the crates.io registry: `hello_world_e2e` in `entangle-runtime`, and `authoring`, `catalog`, `package_inputs` and `reproducible` in `entangle-cli`. The CI `test` job installs the target.
- Behaviour on real networks, a real tailnet and a real Docker daemon: `scripts/acceptance`, see [docs/testing.md](docs/testing.md).

## Filing an issue

Use the templates in `.github/ISSUE_TEMPLATE/`. Reference the spec section if behavior is in question. Security issues go to the [SECURITY.md](SECURITY.md) channel, NOT public issues.

## Code of Conduct

We follow the [Contributor Covenant 2.1](CODE_OF_CONDUCT.md). Reports to `conduct@entanglement.dev`.

## Supply-chain audits

```bash
cargo install cargo-deny cargo-audit
cargo install cargo-vet --version 0.10.5 --locked
cargo deny check          # bans / licenses / advisories / sources
cargo audit               # RustSec database
cargo vet --locked        # every dependency in the root Cargo.lock is audited or exempted
```

After a change of `Cargo.lock`, run `cargo vet regenerate exemptions` and commit
the result. The direct dependencies of the trust layer are pinned with `=` in the
root `Cargo.toml`. [`supply-chain/README.md`](supply-chain/README.md) has the
steps for changing such a version and the policy, and says what an exemption
means.

## Iteration sprint

`.iterations/` carries a snapshot of the 80-iteration completion sprint that
took the codebase from Phase-1-complete to Phase-2-scaffolded. See
`.iterations/PLAN.md` for the criteria list and `LOG.md` for the per-iter
grading record. It is a record, not a task list: of the items it names as
`NotImplemented`, only the `Attested` integrity policy still is. What is not
done today is in [`STATUS.md`](STATUS.md).

## Bus factor

Every named role in `docs/maintainers/roles.toml` should have ≥2 holders.
The weekly `.github/workflows/bus-factor.yml` job fails by design until
additional maintainers are seated; if you want to take on a role, open a
PR adding yourself to the relevant role doc.
