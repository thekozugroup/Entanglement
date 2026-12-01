#!/bin/sh
set -eu
export LC_ALL=C
cat /etc/os-release
dpkg --print-architecture
for tool in gcc g++-aarch64-linux-gnu binutils-aarch64-linux-gnu libc6-dev-arm64-cross libc6-arm64-cross libc6-dev make git python3 tar gzip binutils; do
    dpkg-query -W -f='${Package} ${Version}\n' "$tool"
done
apt-cache policy b3sum
sha256sum /var/lib/apt/lists/*InRelease
sha256sum /usr/bin/aarch64-linux-gnu-gcc /usr/bin/aarch64-linux-gnu-g++ /usr/bin/aarch64-linux-gnu-ld /usr/aarch64-linux-gnu/lib/libc.so.6 /usr/aarch64-linux-gnu/lib/ld-linux-aarch64.so.1 /qemu-aarch64
aarch64-linux-gnu-gcc --version | head -1
aarch64-linux-gnu-g++ --version | head -1
/seed/toolchain/bin/rustc -Vv
/qemu-aarch64 --version | head -1
/qemu-aarch64 -L /usr/aarch64-linux-gnu /usr/aarch64-linux-gnu/lib/ld-linux-aarch64.so.1 --version | head -1
df -h /private
