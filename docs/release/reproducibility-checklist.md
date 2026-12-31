# Reproducibility checklist

Spec: `docs/architecture.md` §9.3 ("A regression that breaks reproducibility is
a P0 release-blocker, documented in `docs/release/reproducibility-checklist.md`").
This is the list a release engineer works through before cutting a release tag.

It covers **plugin packages** (`*.tar.zst` built by `entangle plugins build`).
A package must be byte-identical for the same source, toolchain and signing key,
on the same host twice and, for WebAssembly plugins, across hosts. It does not
cover the archives with the `entangle` and `entangled` binaries: `release.yml`
builds each of them on two machines and stops when they differ
([publishing.md](./publishing.md), "Rebuilding a published archive").

## 1. What makes the output deterministic

Read these once; the checklist below verifies them.

| Input | How it is pinned | Where |
|---|---|---|
| Absolute build paths in the wasm | rustc runs with `--remap-path-prefix` for the project dir, every path dependency, the cargo target dir, `$CARGO_HOME`, `$RUSTUP_HOME` and the sysroot | `crates/entangle-cli/src/cmd/repro.rs` (`remap_flags`) |
| Location of path dependencies | cargo hashes it into the `-C metadata` value of every crate that uses them; the build replaces the value by one without paths and records the scheme as `build.crate_ids` | `crate_ids.rs` |
| cargo settings outside the project | `CARGO_PROFILE_*` and other variables are removed, wrappers and compilers in configuration files are overridden, `[profile.release]`, `[patch]`, `paths` and a wasm `linker` are refused (`ENTANGLE-E0970`) | `build_env.rs` |
| Timestamps | The only timestamp is `created_at` in the signature bundle; it is `--source-date-epoch`, else `SOURCE_DATE_EPOCH`, else the fixed `REPRODUCIBLE_EPOCH` (2024-01-01T00:00:00Z) | `repro.rs` (`resolve_epoch`) |
| Dependency resolution | `cargo build --locked` against a committed `Cargo.lock`; packaging refuses without one (`ENTANGLE-E0830`, ATC-PKG-3) | `repro.rs` (`require_lockfile`) |
| Rust toolchain | Every plugin project has a `rust-toolchain.toml` with an exact `channel`; packaging refuses a missing or inexact pin, or one that is not the compiler in use (`ENTANGLE-E0943`). The workspace and the CI workflows use `1.91.1` | `repro.rs` (`require_pinned_toolchain`), each plugin directory, `rust-toolchain.toml`, `.github/workflows/*.yml` |
| Compiler wrappers | `RUSTC_WRAPPER` and its `CARGO_BUILD_*` forms, and `[build] rustc` / `rustc-wrapper` in the project's cargo config, are refused (`ENTANGLE-E0943`) | `repro.rs` (`require_no_compiler_override`) |
| WIT interface versions | `[build] wit_world` and every WIT import of another package must name an exact `@x.y.z`; packaging refuses a floating one (`ENTANGLE-E0942`) | `repro.rs` (`require_pinned_wit_world`, `require_pinned_wit_imports`) |
| Archive layout, mtimes, owners, modes, zstd level | Fixed in the packer | `crates/entangle-oci` (`pack`) |
| Manifest serialisation | `toml::to_string_pretty` over an ordered table | `package.rs` |
| Signature | Ed25519 is deterministic: with a fixed `created_at` the bundle is a function of (artifact, manifest, key) | `entangle-signing` |
| Compression threads | zstd level 19, one thread. `--threads N` warns: the archive is then not bit-stable across thread counts | `entangle-oci` (`pack`, `pack_with_threads`) |
| Detached archive signature | `<name>-<version>.tar.zst.sig`: Ed25519 by the publisher key over the plugin id and the archive's SHA-256, so it reproduces with the archive | `entangle-oci` (`sign_archive`) |
| Locale and time zone | The cargo build runs with `LC_ALL=C` and `TZ=UTC` | `package.rs` |
| Archive contents | `entangle.toml`, `plugin.wasm`, `plugin.wasm.sig`, `provenance.json` (native plugins: `plugin.bin` and `plugin.bin.sig` instead of the wasm files) | `entangle-oci` |
| Native plugins | Same recipe; `provenance.json` also records the host triple. Byte-identical on the same kind of host only (the executable depends on the system linker and C runtime), so native packages are outside the cross-host check | `package.rs` (`build_native_in`), `crates/entangle-cli/tests/native_plugins.rs` |

`provenance.json` records the source-tree SHA-256 (ignoring `.git`, and
`target/` and `dist/` directly under the project root), the digests of path
dependencies, workspace files and the other files that the build read, the git
commit when available and whether the source was exactly that commit, the toolchain, the build flags, and the zstd
version and threads of the archive. It is **not** covered by the
publisher signature; `plugins verify --rebuild` is what validates it.

## 2. Before tagging

Tick every box on the commit that will be tagged.

- [ ] `Cargo.lock` is committed and current (`cargo metadata --locked` succeeds).
      Every plugin that ships has its own committed `Cargo.lock`
      (`plugins build` fails with `ENTANGLE-E0830` otherwise).
- [ ] Every plugin that ships has a `rust-toolchain.toml` pinning the same exact
      release as the workspace and the CI workflows (`plugins build` fails with
      `ENTANGLE-E0943` when the pin is missing or not exact). Change them together
      (`cargo test -p entangle-cli --test reproducible repository_plugins`
      checks the plugins).
- [ ] No package was built with `--threads`.
- [ ] The working tree is clean (`git status`), so the packaged source is the
      tagged one. A dirty tree is recorded in the package as `"git_dirty": true`.
- [ ] `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` are unset, or the same for every
      build of the package: they are kept and recorded in the provenance.
- [ ] `SOURCE_DATE_EPOCH` is unset (fixed epoch), or set to the same value
      everywhere the package is built. Record the value in the release notes.
- [ ] The signing key used by the reproducibility jobs is the public test key
      `tests/fixtures/repro-ci-key.pem`. It never signs a release package.

## 3. Local verification

```sh
cargo build --release --locked -p entangle-cli
bin=$PWD/target/release/entangle
work=$(mktemp -d)

# Two builds from separate copies in different directories, so that a dropped
# path remap changes the digest.
for n in 1 2; do
  mkdir -p "$work/repro$n" && cp -r examples/hello-world "$work/repro$n/"
  rm -rf "$work/repro$n/hello-world/target" "$work/repro$n/hello-world/dist"
  # Point the SDK path dependency at this checkout.
  sed -i.bak "s|../../crates/entangle-sdk|$PWD/crates/entangle-sdk|" "$work/repro$n/hello-world/Cargo.toml"
  rm "$work/repro$n/hello-world/Cargo.toml.bak"
  "$bin" plugins build "$work/repro$n/hello-world" \
      --key tests/fixtures/repro-ci-key.pem --out "$work/repro$n/out"
done
sha256sum "$work"/repro1/out/*.tar.zst "$work"/repro2/out/*.tar.zst   # must match

# Rebuild verification needs the test key trusted. Use a throwaway keyring,
# never your own.
pub=$(grep -v '^-' tests/fixtures/repro-ci-key.pem | base64 -d | tail -c 32 | od -An -tx1 | tr -d ' \n')
HOME="$work/home" "$bin" keyring add "$pub" --name repro-ci
"$bin" plugins verify "$work"/repro1/out/*.tar.zst --rebuild \
    --source "$work/repro2/hello-world" --keyring "$work/home/.entangle/keyring.toml"
```

On macOS use `shasum -a 256` in place of `sha256sum`.

- [ ] The two SHA-256 digests are identical.
- [ ] `plugins verify --rebuild` prints `PASS`. On `FAIL: <first difference>`
      the message names what differs (source digest, path dependency, toolchain,
      flags, host, manifest, artifact or signature): fix that. Do not re-run
      until it passes.
- [ ] `cargo test -p entangle-cli --test reproducible` passes (ATC-PKG-1, -3, -4
      and the structure check of the workflow for ATC-PKG-2).

Both builds here use the same SDK checkout. This procedure does not show that a
build against a checkout at another path gives the same bytes.

## 4. CI verification (must be green on the release commit)

`.github/workflows/reproducibility.yml` (ATC-PKG-1, ATC-PKG-2):

- [ ] `serial_double_build`: two builds on one Linux runner from different
      directories produce the same SHA-256.
- [ ] `cross_host_matrix`: every host in the matrix (Ubuntu 22.04, Ubuntu 24.04
      and macOS 15) built hello-world and uploaded its digest.
- [ ] `compare`: one digest per matrix host was found and all are equal. The
      comparison runs **only** in CI; the local ATC-PKG-2 test checks the
      workflow's shape, not the result.

The workflow runs on pushes to `main`, on pull requests that touch the paths it
lists, and by manual dispatch. For a release, dispatch it on the release commit
even if no listed path changed.

`.github/workflows/release.yml` (release archives):

- [ ] `compare`: the two builds of each of the four targets have the same
      digest. It runs after the tag is pushed, and in a trial run by manual
      dispatch; a difference stops the run before anything is signed. Both
      builds use the same runner image and checkout path, so this does not show
      that a build elsewhere gives the same bytes.

## 5. After publishing

- [ ] A machine that did not build a published plugin package rebuilds it:
      `entangle plugins verify <package> --rebuild --source <plugin directory in a checkout of the tagged commit>`
      prints `PASS`.
- [ ] `entangle release verify` passes for every release archive (Ed25519 and
      cosign, with the cosign identity pinned to the tag). The Ed25519 signature
      needs the release key (`docs/governance/key-ceremony.md`).
- [ ] The release notes carry the digests from section 3 and the CI run URL.

## 6. Known limits

Do not treat these as regressions, and do not claim more.

- `plugins verify --rebuild` needs a local copy of the source repository: the
  package does not record a URL. `--clone` rebuilds from a fresh clone of that copy
  at the recorded commit (submodules are not filled in).
- The archive's bytes are compared only when the verifying `entangle` has the
  zstd version that the package records. With another version, a note says that
  only the files in the archive were compared.
- Environment variables that a build script or `env!` reads are inputs of the
  build that nothing records, except `RUSTFLAGS` and `SOURCE_DATE_EPOCH`.
- Files that a build script reads without `cargo::rerun-if-changed`, or a macro
  without telling the compiler, are not in the provenance. Nor are symbolic links
  and directories with a `CACHEDIR.TAG` or a `plugin.*.sig` inside a directory that
  a build script names; name such files one by one.
- A package assembled from a pre-built file (`--wasm`, `--bin`) has no build
  recipe and cannot be verified by rebuilding.
- WIT passed inline to `wit_bindgen::generate!` is not checked for exact versions.
- The spec's command names (`cargo entangle package`, `cargo entangle verify`)
  are `entangle plugins build` and `entangle plugins verify`.

## 7. Regression rule (P0)

A change that makes any of the following fail is a **P0 release-blocker**: the
serial double build, the cross-host digest comparison, the `compare` job of
`release.yml`, `verify --rebuild` on the hello-world fixture, or the
`Cargo.lock` requirement.

1. Open an issue labelled `P0` and `release-blocker` that names the failing job
   and the first difference (section 3).
2. Freeze tagging: no `v*.*.*` tag and no release dispatch until the check is
   green on `main` again.
3. Fix forward or revert the commit. Do not weaken the workflow, loosen the
   comparison, drop a host from the matrix or skip a test to turn it green. An
   intended change to the digest (a new toolchain, a new archive field) is a
   reviewed change to the pinned inputs in section 1 and updates this file in
   the same change.
4. After the fix, run sections 3 and 4 again in full and record the green run in
   the issue before closing it. For `compare`, a trial run of `release.yml`
   (manual dispatch with an empty `tag`) shows the result without a tag.
