#!/bin/sh
set -eu
commit=$1
source_id=$2
sum=$3
base=$4
case "$base" in /private/entangle-native-*) ;; *) exit 2 ;; esac
test "$(id -u)" = 65534
test "$(wc -l </proc/net/route)" -eq 1
test "$(getconf GNU_LIBC_VERSION)" = "glibc 2.35"
test ! -e "$base"
mkdir -m 700 "$base"
export HOME="$base/home" CARGO_HOME="$base/cargo" CARGO_TARGET_DIR="$base/target"
export PATH=/seed/toolchain/bin:/inputs/e618d002-x86:/usr/bin:/bin
export LC_ALL=C.UTF-8 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
mkdir -p "$HOME" "$CARGO_HOME/registry"
ln -s /inputs/followup-registry/cache "$CARGO_HOME/registry/cache"
cp -R /inputs/followup-registry/index "$CARGO_HOME/registry/index"
chmod -R u+w "$CARGO_HOME/registry/index"
git clone --quiet -b frozen-native /inputs/e618d002-x86/source.bundle "$base/source"
cd "$base/source"
test "$(git rev-parse HEAD)" = "$commit"
test "$(sha256sum Cargo.lock | cut -d ' ' -f1)" = "$sum"
test "$(python3 scripts/production_score.py --source-id)" = "$source_id"
test -z "$(git status --porcelain)"
test ! -e "$CARGO_TARGET_DIR"
target=x86_64-unknown-linux-gnu
rustc -vV
cargo -vV
getconf GNU_LIBC_VERSION
gcc --version
ld --version
readelf --version
set -x
cargo build --release --workspace --bins --locked --target "$target"
set +x
test -z "$(git status --porcelain)"
bindir="$CARGO_TARGET_DIR/$target/release"
epoch=$(git show -s --format=%ct HEAD)
set -x
python3 scripts/package-native-release.py --version v0.1.0 --target "$target" --bin-dir "$bindir" --source-date-epoch "$epoch" --output-dir "$base/archive"
archive="$base/archive/entanglement-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
python3 scripts/official_native_release.py "$target" "$archive"
bash scripts/verify-release.sh --checksums-only "$archive"
set +x
for binary in entangle entangled cargo-entangle xtask; do sha256sum "$bindir/$binary"; done
for binary in entangle entangled; do
  readelf -WhlVd "$bindir/$binary" > "$base/$binary.readelf.txt"
done
sha256sum "$archive"
df -B1 "$base"
