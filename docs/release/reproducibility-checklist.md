# Reproducibility checklist

Spec: `docs/architecture.md` §9.3 ("A regression that breaks reproducibility is
a P0 release-blocker, documented in `docs/release/reproducibility-checklist.md`").
This is the list a release engineer works through before cutting a release tag.
It describes what the code enforces today; where the spec text goes further,
the gap is marked **(spec, not enforced)**.

A plugin package (`*.tar.zst`) built by `entangle plugins build` must be
**byte-identical** for the same source, toolchain and signing key, on the same
host twice, and across hosts. A release whose packages are not reproducible is
not releasable: see "Regression rule" at the end.

## 1. What makes the output deterministic

Read these once; the checklist below verifies them.

| Input | How it is pinned | Where |
|---|---|---|
| Absolute build paths in the wasm | rustc runs with `--remap-path-prefix` for the project dir, every path dependency, the cargo target dir, `$CARGO_HOME`, `$RUSTUP_HOME` and the sysroot | `crates/entangle-cli/src/cmd/repro.rs` (`remap_flags`) |
| Location of path dependencies | cargo hashes it into the `-C metadata` value of every crate that uses them; the build replaces the value by one without paths and records the scheme as `build.crate_ids` | `crate_ids.rs` |
| cargo settings outside the project | `CARGO_PROFILE_*` and other variables are removed, wrappers and compilers in configuration files are overridden, `[profile.release]`, `[patch]`, `paths` and a wasm `linker` are refused (`ENTANGLE-E0970`) | `build_env.rs` |
| Timestamps | The only timestamp is `created_at` in the signature bundle; it is `--source-date-epoch`, else `SOURCE_DATE_EPOCH`, else the fixed `REPRODUCIBLE_EPOCH` (2024-01-01T00:00:00Z) | `repro.rs` (`resolve_epoch`) |
| Dependency resolution | `cargo build --locked` against a committed `Cargo.lock`; packaging refuses without one (`ENTANGLE-E0830`, ATC-PKG-3) | `repro.rs` (`require_lockfile`) |
| Archive layout, mtimes, owners, modes, zstd parameters | Fixed in the packer | `crates/entangle-oci` (`pack`) |
| Manifest serialisation | `toml::to_string_pretty` over an ordered table | `package.rs` |
| Signature | Ed25519 is deterministic: with a fixed `created_at` the bundle is a function of (artifact, manifest, key) | `entangle-signing` |
| Rust toolchain | Every plugin project carries a `rust-toolchain.toml` with an exact `channel` (`"1.91.1"`); packaging refuses a missing or inexact pin, or one that is not the compiler in use (`ENTANGLE-E0943`). The workspace's own `rust-toolchain.toml` pins `channel = "1.91"` for building `entangle` itself; CI uses the same line | `repro.rs` (`require_pinned_toolchain`), each plugin directory, repo root, `.github/workflows/*.yml` |
| WIT interface versions | `[build] wit_world` and every WIT import of another package must name an exact `@x.y.z`; packaging refuses a floating one (`ENTANGLE-E0942`) | `repro.rs` (`require_pinned_wit_world`, `require_pinned_wit_imports`) |
| Compression threads | zstd level 19, one thread. `--threads N` is allowed but warns: the archive is then not bit-stable across thread counts. Release packages are built without it | `entangle-oci` (`pack`, `pack_with_threads`) |
| Detached archive signature | `<name>-<version>.tar.zst.sig`: Ed25519 over the archive's SHA-256, deterministic, so it reproduces with the archive | `entangle-oci` (`sign_archive`) |
| Locale and time zone | The cargo build is run with `LC_ALL=C` and `TZ=UTC` | `package.rs` |
| Archive contents | `entangle.toml`, `plugin.wasm`, `plugin.wasm.sig`, `provenance.json`, alphabetical (native plugins: `plugin.bin`, `plugin.bin.sig`) | `entangle-oci` |
| Native plugins | Same recipe as wasm; `provenance.json` also records the host triple. Byte-identical on the same kind of host only (the executable depends on the system linker and C runtime), so native packages are outside the cross-host check | `package.rs` (`build_native_in`), `crates/entangle-cli/tests/native_plugins.rs` |

`provenance.json` records the source-tree SHA-256 (ignoring `.git`, and
`target/` and `dist/` directly under the project root), the digests of path
dependencies and workspace files, the git commit when available and whether
the source was exactly that commit, the toolchain, the build flags, and the zstd
version and threads of the archive. It is **not** covered by the
publisher signature; `plugins verify --rebuild` is what validates it.

## 2. Before tagging

Tick every box on the commit that will be tagged.

- [ ] `Cargo.lock` is committed and current (`cargo metadata --locked` succeeds).
      Every plugin that ships has its own committed `Cargo.lock`
      (`plugins build` fails with `ENTANGLE-E0830` otherwise).
- [ ] Every plugin that ships has a `rust-toolchain.toml` pinning an exact
      release (`plugins build` fails with `ENTANGLE-E0943` otherwise), all of
      them the same release, inside the line the workspace `rust-toolchain.toml`
      and the CI workflows use. Do not bump one without the others
      (`cargo test --workspace --test reproducible repository_plugins` checks it).
- [ ] No package was built with `--threads`: the release archive is the
      single-threaded one.
- [ ] Working tree is clean (`git status`): a dirty tree changes the source digest,
      and the package then records `"git_dirty": true`.
- [ ] No release step sets `RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS` differently
      from the documented build; the reproducible build replaces
      `build.rustflags` from `.cargo/config.toml`.
- [ ] `SOURCE_DATE_EPOCH` is either unset (fixed epoch) or set to the same value
      in every release job. Record the value in the release notes.
- [ ] The signing key used by the reproducibility jobs is the public test key
      `tests/fixtures/repro-ci-key.pem`. It must never sign a release package.

## 3. Local verification (any host)

```
cargo build --release --locked -p entangle-cli
# two builds from separate copies, in different directories, so a dropped
# path remap changes the digest:
for n in 1 2; do
  mkdir -p /tmp/repro$n && cp -r examples/hello-world /tmp/repro$n/
  rm -rf /tmp/repro$n/hello-world/target
  # point the SDK path dependency at this checkout
  sed -i "s|../../crates/entangle-sdk|$PWD/crates/entangle-sdk|" /tmp/repro$n/hello-world/Cargo.toml
  target/release/entangle plugins build /tmp/repro$n/hello-world \
      --key tests/fixtures/repro-ci-key.pem --out /tmp/repro$n/out
done
sha256sum /tmp/repro1/out/hello-world-*.tar.zst /tmp/repro2/out/hello-world-*.tar.zst   # must match
```

- [ ] The two SHA-256 digests are identical.
- [ ] `entangle plugins verify <package.tar.zst> --rebuild --source <source dir>`
      prints `PASS`. On `FAIL: <first difference>` the difference names the
      layer (source digest, toolchain, flags, manifest, wasm, signature): fix
      that layer, do not re-run until it passes.
- [ ] `cargo test --workspace --test reproducible` passes (ATC-PKG-1, -3, -4 and
      the structure check for ATC-PKG-2 in `crates/entangle-cli/tests/reproducible.rs`).

## 4. CI verification (must be green on the release commit)

`.github/workflows/reproducibility.yml` (ATC-PKG-1, ATC-PKG-2):

- [ ] `serial_double_build`: two builds on ubuntu-24.04 from different
      directories produce the same SHA-256.
- [ ] `cross_host_matrix`: hello-world is built on macos-14, ubuntu-22.04 and
      ubuntu-24.04, each uploading its digest.
- [ ] `compare`: exactly three digests were found and all are equal.
      The comparison runs **only** in CI; the local ATC-PKG-2 test checks the
      workflow's shape, not the result.

The workflow runs on pushes to `main`, on pull requests touching
`entangle-cli`, `entangle-oci`, `entangle-signing`, `entangle-sdk`,
`examples/hello-world`, the fixture key or the workflow itself, and by manual
dispatch. For a release, run it by dispatch on the release commit even if no
such path changed.

## 5. After publishing

- [ ] Rebuild a published package independently (a machine that did not build
      it) with `entangle plugins verify <package> --rebuild --source <checkout of the tagged commit>`;
      the result is `PASS`.
- [ ] `entangle release verify` passes for the release artifacts (Ed25519 and
      cosign), with the cosign identity pinned to the tag.
- [ ] Attach the digests from section 3 and the CI run URL to the release notes.

## 6. Known limits (do not treat as regressions, do not claim more)

- `plugins verify --rebuild` needs a local copy of the source repository: the
  package does not record a URL. `--clone` rebuilds from a fresh clone of that copy
  at the recorded commit (submodules are not filled in).
- The archive's bytes are compared only when the verifying `entangle` has the
  zstd version that the package records. With another version, a note says that
  only the files in the archive were compared.
- Environment variables that a build script or `env!` reads are inputs of the
  build that nothing records, except `RUSTFLAGS` and `SOURCE_DATE_EPOCH`.
- The spec's example names (`cargo entangle package`, `cargo entangle verify`)
  are `entangle plugins build` and `entangle plugins verify` in the shipped CLI.

## 7. Regression rule (P0)

A change that makes any of the following fail is a **P0 release-blocker**:
the serial double build, the cross-host digest comparison, `verify --rebuild`
on the hello-world fixture, or the `Cargo.lock` requirement.

1. Open an issue labelled `P0` and `release-blocker` naming the failing job and
   the first differing layer (section 3).
2. Freeze tagging: no `v*.*.*` tag, no `release.yml` dispatch, until the check is
   green on `main` again.
3. Fix forward or revert the offending commit. Do not weaken the workflow,
   loosen the comparison, drop a host from the matrix, or skip a test to turn it
   green; a legitimately intentional change to the digest (a new toolchain, a
   new archive field) is a reviewed change to the pinned inputs in section 1 and
   must update this file in the same change.
4. After the fix, re-run section 3 and 4 in full and record the green run in
   the issue before closing it.
