#!/usr/bin/env bash
# Verify a downloaded release tarball.
#
#   scripts/verify-release.sh [--tag vX.Y.Z] [--release-key HEX] <tarball>
#
# Exits 0 only when the SHA-256 in <tarball>.sha256 matches and cosign verified
# <tarball>.sigstore as signed by the release workflow run on the release's own
# tag. A missing cosign or a missing bundle is a failure. <tarball>.b3 is checked
# when b3sum is installed.
#
# The Ed25519 release signature (<tarball>.ed25519) is checked with
# `entangle release verify` when both the file and an `entangle` binary exist.
# Otherwise the script says that it was not checked.
set -euo pipefail

REPO="thekozugroup/Entanglement"
ISSUER="https://token.actions.githubusercontent.com"

usage() {
    cat <<'USAGE'
Usage: verify-release.sh [options] <tarball>

Needs <tarball>.sha256 and <tarball>.sigstore next to the tarball, and cosign.

Options:
  --tag vX.Y.Z       The release this file should be. Needed only when the file
                     does not have its released name
                     (entanglement-<tag>-<target>.tar.gz).
  --release-key HEX  Release public key for the Ed25519 signature, instead of
                     the release keyring (~/.entangle/release-keyring.toml).
                     With this option the Ed25519 check must run.
  -h, --help         Show this help.

Environment:
  ENTANGLE           The entangle binary for the Ed25519 check (default: the one
                     on PATH). Use a copy you already trust, not one from the
                     tarball being verified.
USAGE
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

tag=""
release_key=""
while [ "$#" -gt 0 ]; do
    case "$1" in
    --tag)
        [ "$#" -ge 2 ] || die "--tag needs a value"
        tag="$2"
        shift 2
        ;;
    --release-key)
        [ "$#" -ge 2 ] || die "--release-key needs a value"
        release_key="$2"
        shift 2
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    --)
        shift
        break
        ;;
    -*)
        usage >&2
        die "unknown option: $1"
        ;;
    *) break ;;
    esac
done
if [ "$#" -ne 1 ]; then
    usage >&2
    exit 1
fi
tarball="$1"
case "$tarball" in -*) tarball="./$tarball" ;; esac
[ -f "$tarball" ] || die "no such file: $tarball"

# ── Which release ────────────────────────────────────────────────────────────
# The certificate identity is pinned to one tag, so an older release renamed to
# a newer version fails.
tag_pattern='v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?'
name_pattern="^entanglement-(${tag_pattern})-(x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu|x86_64-apple-darwin|aarch64-apple-darwin)\.tar\.gz\$"
named_tag=""
if [[ "${tarball##*/}" =~ $name_pattern ]]; then
    named_tag="${BASH_REMATCH[1]}"
fi
if [ -z "$tag" ]; then
    [ -n "$named_tag" ] ||
        die "cannot tell which release $tarball is: keep the released file name, or pass --tag vX.Y.Z"
    tag="$named_tag"
else
    [[ "$tag" =~ ^${tag_pattern}$ ]] || die "--tag $tag is not a release tag (vX.Y.Z or vX.Y.Z-rc1)"
    if [ -n "$named_tag" ] && [ "$tag" != "$named_tag" ]; then
        die "--tag $tag does not match the release in the file name ($named_tag)"
    fi
fi

# ── Checksums ────────────────────────────────────────────────────────────────
# Hash the requested file and compare with the first field of the sidecar. The
# file name inside a sidecar is not used: it can name a different file.
check_digest() { # label sidecar command...
    local label="$1" sidecar="$2" expected actual
    shift 2
    [ -f "$sidecar" ] || die "missing $sidecar"
    expected=$(awk 'NR == 1 { print tolower($1) }' "$sidecar")
    [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || die "malformed checksum file: $sidecar"
    actual=$("$@" <"$tarball" | awk 'NR == 1 { print tolower($1) }')
    [ "$actual" = "$expected" ] || die "$label mismatch: $tarball does not match $sidecar"
    printf '%s: ok\n' "$label"
}

if command -v sha256sum >/dev/null 2>&1; then
    check_digest SHA-256 "$tarball.sha256" sha256sum
elif command -v shasum >/dev/null 2>&1; then
    check_digest SHA-256 "$tarball.sha256" shasum -a 256
else
    die "install sha256sum or shasum to check the SHA-256"
fi
checked="SHA-256"

if [ ! -f "$tarball.b3" ]; then
    echo "note: no $tarball.b3, so BLAKE3 was not checked" >&2
elif ! command -v b3sum >/dev/null 2>&1; then
    echo "warning: b3sum is not installed, so BLAKE3 was not checked" >&2
else
    check_digest BLAKE3 "$tarball.b3" b3sum
    checked="$checked, BLAKE3"
fi

# ── Sigstore signature ───────────────────────────────────────────────────────
command -v cosign >/dev/null 2>&1 ||
    die "cosign is not installed, so the signature cannot be checked. $tarball is NOT verified."
[ -f "$tarball.sigstore" ] ||
    die "missing $tarball.sigstore, so the signature cannot be checked. $tarball is NOT verified."
# has_certificate <bundle-file>, as in install.sh
# The signer's identity is read from the certificate in the bundle, so only the
# Sigstore bundle format with a certificate, which the release workflow writes,
# is accepted. `\u` could spell a field name in another way.
has_certificate() {
    LC_ALL=C awk '{ line = tolower($0) }
        index(line, "\"certificate\"") { found = 1 }
        index(line, "\"cert\"") || index(line, "\"publickey\"") ||
            index(line, "\"public_key\"") || index(line, "\\u") { other = 1 }
        END { exit !(found && !other) }' "$1"
}
has_certificate "$tarball.sigstore" ||
    die "$tarball.sigstore carries no certificate, or is not in the format of a release. NOT verified."
cosign verify-blob \
    --bundle "$tarball.sigstore" \
    --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${tag}" \
    --certificate-oidc-issuer "$ISSUER" \
    "$tarball" ||
    die "cosign did not verify $tarball as built by the release workflow for $tag. NOT verified."
checked="$checked, cosign signature"

# ── Ed25519 release signature ────────────────────────────────────────────────
entangle="${ENTANGLE:-entangle}"
not_checked=""
if [ ! -f "$tarball.ed25519" ]; then
    not_checked="there is no $tarball.ed25519"
elif ! command -v "$entangle" >/dev/null 2>&1; then
    not_checked="no '$entangle' binary was found (set ENTANGLE to one you trust)"
else
    arguments=(release verify "$tarball" --tag "$tag")
    if [ -n "$release_key" ]; then
        arguments+=(--release-key "$release_key")
    fi
    "$entangle" "${arguments[@]}" ||
        die "'entangle release verify' failed. $tarball is NOT verified."
    checked="$checked, Ed25519 release signature"
fi
if [ -n "$not_checked" ]; then
    [ -z "$release_key" ] ||
        die "--release-key was given, but $not_checked. $tarball is NOT verified."
    echo "note: the Ed25519 release signature was NOT checked: $not_checked" >&2
fi

printf '✓ %s verified for %s: %s\n' "$tarball" "$tag" "$checked"
if [ -n "$not_checked" ]; then
    echo "  NOT checked: Ed25519 release signature"
fi
