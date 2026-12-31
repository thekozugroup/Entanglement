# Sourced by the build.sh of every committed .wasm fixture, before it runs cargo.
#
# The committed files are compared byte for byte with a rebuild, so a build must
# not depend on where this repository, CARGO_HOME or the toolchain are. Two
# things would make it depend on that:
#   - rustc writes paths of source files into panic messages;
#   - cargo derives the identity of a crate from the path of a path dependency
#     (entangle-sdk), and that identity decides how rustc orders the code.
# The paths are remapped to fixed names, and fixture-rustc.sh gives every crate
# an identity without a path. `entangle plugins build` does the same for
# packages (crates/entangle-cli/src/cmd/repro.rs).
#
# cargo does not rebuild a crate when only fixture-rustc.sh changed: delete the
# target directories after a change to it.
#
# Not covered: profile or target settings in a cargo configuration file, and a
# registry that replaces crates.io.

fixture_scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
fixture_cargo_home="${CARGO_HOME:-$HOME/.cargo}"
fixture_sysroot="$(rustup run 1.91.1 rustc --print sysroot)"
fixture_commit="$(rustup run 1.91.1 rustc --version --verbose | sed -n 's/^commit-hash: //p')"

# Settings of the caller that would change the bytes, or that only work with a
# wrapper of the caller. (No match of a prefix expands to nothing.)
unset RUSTC_WORKSPACE_WRAPPER RUSTC_BOOTSTRAP CARGO_RESOLVER_FEATURE_UNIFICATION
for fixture_setting in ${!CARGO_PROFILE_@} ${!CARGO_UNSTABLE_@}; do
  unset "$fixture_setting"
done
export CARGO_INCREMENTAL=0
export RUSTC_WRAPPER="$fixture_scripts/fixture-rustc.sh"

# This replaces RUSTFLAGS. rustc uses the last prefix that matches, so a
# directory that can be inside another one comes later.
printf -v CARGO_ENCODED_RUSTFLAGS '%s\x1f%s\x1f%s' \
  "--remap-path-prefix=$(dirname "$fixture_scripts")=/entangle/src" \
  "--remap-path-prefix=$fixture_cargo_home=/entangle/cargo" \
  "--remap-path-prefix=$fixture_sysroot/lib/rustlib/src/rust=/rustc/$fixture_commit"
export CARGO_ENCODED_RUSTFLAGS
