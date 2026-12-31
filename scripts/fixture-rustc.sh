#!/usr/bin/env bash
# The RUSTC_WRAPPER of the fixture builds (scripts/fixture-env.sh). cargo calls
# it with the compiler and the compiler's arguments.
#
# It replaces cargo's `-C metadata=<hash>`, which contains the path of a path
# dependency, by the package, version, crate and target. The hash is also in the
# name of a package's OUT_DIR, so that directory is remapped to a fixed name.
# Everything else is passed on unchanged.
set -euo pipefail
rustc=$1
shift
args=("$@")
if [ -n "${CARGO_PKG_NAME:-}" ]; then
  crate='' target=host
  for ((i = 0; i + 1 < ${#args[@]}; i++)); do
    case ${args[i]} in
      --crate-name) crate=${args[i + 1]} ;;
      --target) target=${args[i + 1]} ;;
    esac
  done
  for ((i = 0; i + 1 < ${#args[@]}; i++)); do
    if [[ ${args[i]} == -C && ${args[i + 1]} == metadata=* ]]; then
      args[i + 1]="metadata=fixture:$CARGO_PKG_NAME@$CARGO_PKG_VERSION:$crate:$target"
      if [ -n "${OUT_DIR:-}" ]; then
        args+=("--remap-path-prefix=$OUT_DIR=/entangle/target/build/$CARGO_PKG_NAME-$CARGO_PKG_VERSION/out")
      fi
      break
    fi
  done
fi
exec "$rustc" ${args[@]+"${args[@]}"}
