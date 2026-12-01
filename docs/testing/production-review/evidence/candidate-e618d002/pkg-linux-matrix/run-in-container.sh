#!/bin/sh
set -eu
version=$1
work=$2
commit=$3
. /etc/os-release
test "$VERSION_ID" = "$version"
test "$(id -u)" = 65534
test "$(wc -l </proc/net/route)" -eq 1
test ! -e "$work"
mkdir -m 700 "$work"
export HOME="$work/home" TMPDIR="$work/tmp" CARGO_HOME="$work/cargo"
export PATH="/inputs/e618d002-x86:/seed/toolchain/bin:/usr/bin:/bin"
export LC_ALL=C.UTF-8 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
mkdir -p "$HOME" "$TMPDIR" "$CARGO_HOME/registry"
ln -s /seed/registry/cache "$CARGO_HOME/registry/cache"
cp -R /seed/registry/index "$CARGO_HOME/registry/index"
chmod -R u+w "$CARGO_HOME/registry/index"
git clone --quiet -b frozen-native /inputs/e618d002-x86/source.bundle "$work/source"
test "$(git -C "$work/source" rev-parse HEAD)" = "$commit"
test -z "$(git -C "$work/source" status --porcelain)"
cd "$work"
set -x
getconf GNU_LIBC_VERSION
git --version
gcc --version
rustc -vV
cargo -vV
cargo entangle --version
sha256sum /inputs/e618d002-x86/cargo-entangle /seed/toolchain/bin/cargo /seed/toolchain/bin/rustc
cargo entangle package "$work/source/examples/hello-world" --source-url https://github.com/thekozugroup/Entanglement.git --key /inputs/e618d002-x86/public-repro-fixture-seed.pem --out "$work/hello-world.tar.zst"
cargo entangle sign "$work/hello-world.tar.zst" --key /inputs/e618d002-x86/public-repro-fixture-seed.pem
sha256sum "$work/hello-world.tar.zst" "$work/hello-world.tar.zst.sig"
