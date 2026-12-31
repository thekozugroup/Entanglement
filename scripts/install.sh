#!/bin/sh
# Entanglement installer — POSIX sh, safe to pipe from curl:
#
#   curl -fsSL https://raw.githubusercontent.com/thekozugroup/Entanglement/main/scripts/install.sh | sh
#
# Downloads a release tarball from GitHub Releases and installs the `entangle`
# (CLI) and `entangled` (daemon) binaries into a user-writable prefix.
#
# Before anything is extracted, the SHA-256 checksum must match. When `cosign` is
# installed, the release signature must verify too. Without cosign only the
# checksum is checked, and the script says so. The checksum comes from the same
# place as the tarball, so it does not detect a replaced release.
#
# Both binaries are staged inside the destination directory and must report the
# requested version before they replace anything. If replacing them fails, the
# previous files are put back.
#
# Artifact naming is dictated by .github/workflows/release.yml:
#
#   entanglement-<tag>-<rust-target>.tar.gz          (+ .sha256, .b3, .sigstore)
#
# where <tag> is the git tag *including* its leading "v" (e.g. v0.1.0) and the
# tarball unpacks to a single top-level directory of the same stem, containing
# `entangle`, `entangled`, LICENSE, README.md, architecture.md, tutorial.md.
#
# This script deliberately does NOT: use sudo, modify your shell rc files, send
# telemetry, or extract an archive that failed verification.

set -eu
# pipefail is not in POSIX; enable it only on shells that support it (bash, zsh,
# ksh, busybox ash). dash silently lacks it and must not abort here.
# shellcheck disable=SC3040
if (set -o pipefail) 2>/dev/null; then set -o pipefail; fi

REPO="thekozugroup/Entanglement"
RELEASES_URL="https://github.com/${REPO}/releases"
PROJECT="entanglement"

# ── Defaults (overridable by flags / env) ────────────────────────────────────
VERSION=""                       # empty = resolve the latest published release
PREFIX="${PREFIX:-}"             # empty = ${HOME}/.local  (bin dir gets appended)
DRY_RUN=0
ALLOW_ROOT=0
FORCE=0

# ── Output helpers ───────────────────────────────────────────────────────────
# Everything informational goes to stderr so the script stays pipe-friendly.
info() { printf '%s\n' "$*" >&2; }
step() { printf '==> %s\n' "$*" >&2; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

have() { command -v "$1" >/dev/null 2>&1; }

usage() {
    cat <<EOF
Entanglement installer

Usage:
  install.sh [options]

Options:
  --version X.Y.Z     Install a specific release (default: latest).
                      A leading "v" is optional; "0.1.0" and "v0.1.0" are equal.
  --prefix DIR        Install prefix. If DIR ends in /bin it is used verbatim,
                      otherwise "/bin" is appended.
                      Default: \$PREFIX, else \$HOME/.local  (=> \$HOME/.local/bin)
  --dry-run           Print everything that would happen; download and install
                      nothing. Useful for checking OS/arch detection and URLs.
  --allow-root        Permit running as root (refused by default).
  --force             Reinstall even when the requested version is already
                      present.
  -h, --help          Show this help.

Environment:
  PREFIX                    Same as --prefix.
  ENTANGLE_INSTALL_OS       Override detected OS   (testing only: linux|darwin)
  ENTANGLE_INSTALL_ARCH     Override detected arch (testing only: x86_64|aarch64)

Examples:
  install.sh
  install.sh --version 0.1.0 --prefix "\$HOME/.local"
  install.sh --prefix /usr/local          # only if /usr/local/bin is writable
  install.sh --dry-run

Verification:
  The SHA-256 checksum published next to the tarball must always match. When
  cosign is on PATH, the keyless signature (<tarball>.sigstore) must also come
  from the release workflow run on the requested tag; a missing or rejected
  signature stops the install. Without cosign the signature is NOT checked.
  scripts/verify-release.sh, from a repository checkout, does the same checks on
  a downloaded tarball and also the BLAKE3 and Ed25519 ones.
EOF
}

# ── Argument parsing ─────────────────────────────────────────────────────────
parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
        --version)
            [ $# -ge 2 ] || die "--version requires an argument (e.g. --version 0.1.0)"
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#--version=}"
            shift
            ;;
        --prefix)
            [ $# -ge 2 ] || die "--prefix requires an argument (e.g. --prefix \$HOME/.local)"
            PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#--prefix=}"
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --allow-root)
            ALLOW_ROOT=1
            shift
            ;;
        --force)
            FORCE=1
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            die "unknown option: $1"
            ;;
        esac
    done
}

# ── Platform detection ───────────────────────────────────────────────────────
# Maps to the exact Rust target triples built by .github/workflows/release.yml:
#   x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu,
#   x86_64-apple-darwin,      aarch64-apple-darwin
detect_os() {
    if [ -n "${ENTANGLE_INSTALL_OS:-}" ]; then
        printf '%s\n' "$ENTANGLE_INSTALL_OS"
        return 0
    fi
    os="$(uname -s 2>/dev/null || echo unknown)"
    case "$os" in
    Linux) printf 'linux\n' ;;
    Darwin) printf 'darwin\n' ;;
    MINGW* | MSYS* | CYGWIN* | Windows_NT)
        die "native Windows is not supported (Phase 5). Install inside WSL2 and re-run this script there."
        ;;
    *)
        die "unsupported operating system: ${os}. Build from source: https://github.com/${REPO}"
        ;;
    esac
}

detect_arch() {
    if [ -n "${ENTANGLE_INSTALL_ARCH:-}" ]; then
        printf '%s\n' "$ENTANGLE_INSTALL_ARCH"
        return 0
    fi
    arch="$(uname -m 2>/dev/null || echo unknown)"
    case "$arch" in
    x86_64 | amd64 | x64) arch="x86_64" ;;
    aarch64 | arm64) arch="aarch64" ;;
    *)
        die "unsupported CPU architecture: ${arch}. Released targets are x86_64 and aarch64 only; build from source: https://github.com/${REPO}"
        ;;
    esac
    # An Apple-silicon Mac running this script under Rosetta reports x86_64.
    # Prefer the native arm64 build in that case.
    if [ "$arch" = "x86_64" ] && [ "$(uname -s 2>/dev/null || true)" = "Darwin" ] &&
        [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
        arch="aarch64"
    fi
    printf '%s\n' "$arch"
}

target_triple() {
    case "$1/$2" in
    linux/x86_64) printf 'x86_64-unknown-linux-gnu\n' ;;
    linux/aarch64) printf 'aarch64-unknown-linux-gnu\n' ;;
    darwin/x86_64) printf 'x86_64-apple-darwin\n' ;;
    darwin/aarch64) printf 'aarch64-apple-darwin\n' ;;
    *) die "no released build for ${1}/${2}" ;;
    esac
}

# ── Download helpers ─────────────────────────────────────────────────────────
require_downloader() {
    if have curl; then
        DOWNLOADER=curl
    elif have wget; then
        DOWNLOADER=wget
    else
        die "neither curl nor wget is installed — cannot download the release"
    fi
}

# fetch <url> <dest-file>
fetch() {
    case "$DOWNLOADER" in
    curl) curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1" ;;
    wget) wget -q --https-only -O "$2" "$1" ;;
    esac
}

# Print the tag the /releases/latest redirect lands on, e.g. "v0.1.0".
resolve_latest_tag() {
    _url=""
    case "$DOWNLOADER" in
    curl)
        _url="$(curl -fsSL --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' \
            "${RELEASES_URL}/latest" 2>/dev/null || true)"
        ;;
    wget)
        _url="$(wget -q -S --spider --https-only "${RELEASES_URL}/latest" 2>&1 |
            tr -d '\r' | awk '/^[ \t]*Location:/ { u = $2 } END { print u }' || true)"
        [ -n "$_url" ] || _url="${RELEASES_URL}/latest"
        ;;
    esac
    _tag="${_url##*/}"
    case "$_tag" in
    v[0-9]*) printf '%s\n' "$_tag" ;;
    *) return 1 ;;
    esac
}

# Normalize a user-supplied version into a release tag (adds the leading "v")
# and reject anything that is not a plain semver-ish string — the value is
# interpolated into a URL and a filename.
normalize_tag() {
    _t="v${1#v}"
    if ! printf '%s' "$_t" | LC_ALL=C grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9._-]+)?$'; then
        die "invalid --version '$1' (expected X.Y.Z, optionally with a -pre suffix)"
    fi
    printf '%s\n' "$_t"
}

# ── Checksums ────────────────────────────────────────────────────────────────
# Linux ships sha256sum (coreutils); macOS ships shasum. openssl is a last
# resort. Whichever we use, we compare the digest ourselves rather than relying
# on `-c`, so a mismatched *filename* inside the .sha256 file can never make a
# failed comparison look like a pass.
sha256_of() {
    if [ "$OS" = "darwin" ]; then
        if have shasum; then
            shasum -a 256 "$1" | awk '{ print $1 }'
            return 0
        fi
    fi
    if have sha256sum; then
        sha256sum "$1" | awk '{ print $1 }'
    elif have shasum; then
        shasum -a 256 "$1" | awk '{ print $1 }'
    elif have openssl; then
        openssl dgst -sha256 "$1" | awk '{ print $NF }'
    else
        die "no SHA-256 tool found (need sha256sum, shasum, or openssl) — refusing to install unverified binaries"
    fi
}

lower() { printf '%s' "$1" | tr 'ABCDEF' 'abcdef'; }

# ── Prefix resolution ────────────────────────────────────────────────────────
resolve_bindir() {
    _p="$1"
    [ -n "$_p" ] || _p="${HOME:-}/.local"
    [ "$_p" != "/.local" ] || die "\$HOME is not set — pass --prefix DIR explicitly"
    case "$_p" in
    */bin) printf '%s\n' "$_p" ;;
    *) printf '%s\n' "${_p%/}/bin" ;;
    esac
}

# ── Signature ────────────────────────────────────────────────────────────────
SIGNATURE_CHECKED=0

warn_checksum_only() {
    warn "cosign is not installed: ONLY the SHA-256 checksum was verified, NOT the release signature.
  The checksum comes from the same place as the tarball, so it detects a damaged
  download but not a replaced release. To check the signature, install cosign and
  run this script again with --force."
}

# has_certificate <bundle-file>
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

# verify_signature <tarball-file>
verify_signature() {
    if ! have cosign; then
        warn_checksum_only
        return 0
    fi
    step "Verifying the cosign signature"
    fetch "${TARBALL_URL}.sigstore" "$1.sigstore" ||
        die "cosign is installed, but the signature bundle could not be downloaded: ${TARBALL_URL}.sigstore
  Refusing to install. NOTHING was extracted or installed."
    has_certificate "$1.sigstore" ||
        die "the signature bundle of ${TARBALL} carries no certificate, or is not in the format of
  a release. NOTHING was extracted or installed."
    cosign verify-blob \
        --bundle "$1.sigstore" \
        --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${TAG}" \
        --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
        "$1" >&2 ||
        die "cosign did not verify ${TARBALL} as built by the release workflow for ${TAG}.
  NOTHING was extracted or installed."
    SIGNATURE_CHECKED=1
}

# ── Transaction and cleanup ──────────────────────────────────────────────────
TMPDIR_INSTALL=""
# A directory inside BINDIR. Creating it is the lock against a second run, and it
# holds the new and the previous binaries. Set only while this run owns it.
STAGE=""
PUBLISHING=0

restore_previous() {
    _failed=0
    for bin in entangled entangle; do
        # The staged file is still there, so this binary was not replaced.
        [ ! -f "$STAGE/new/$bin" ] || continue
        previous="$STAGE/previous/$bin"
        destination="$BINDIR/$bin"
        if [ -e "$previous" ] || [ -L "$previous" ]; then
            mv -f "$previous" "$destination" || _failed=1
        else
            rm -f "$destination" || _failed=1
        fi
    done
    return "$_failed"
}

cleanup() {
    trap '' HUP INT TERM
    if [ -n "$STAGE" ]; then
        if [ "$PUBLISHING" -eq 0 ] || restore_previous; then
            rm -rf "$STAGE"
        else
            warn "could not restore the previous installation. The previous binaries are in
  ${STAGE}/previous. Copy them back into ${BINDIR}, then remove ${STAGE}."
        fi
    fi
    [ -z "$TMPDIR_INSTALL" ] || rm -rf "$TMPDIR_INSTALL"
    return 0
}

# A trap that returns lets the shell go on with the next command, so each signal
# trap exits. The EXIT trap then cleans up.
trap_signals() {
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
}

# reports_version <path> <name>: succeed only if "<path> --version" prints
# "<name> <requested version>". Prints what went wrong otherwise.
reports_version() {
    if ! reported="$("$1" --version 2>&1)"; then
        printf '%s\n' "$reported"
        return 1
    fi
    if [ "$reported" != "$2 ${TAG#v}" ]; then
        printf "expected '%s %s', got '%s'\n" "$2" "${TAG#v}" "$reported"
        return 1
    fi
    printf '%s\n' "$reported"
}

exit_if_installed() {
    if [ "$FORCE" -ne 1 ] &&
        reports_version "${BINDIR}/entangle" entangle >/dev/null &&
        reports_version "${BINDIR}/entangled" entangled >/dev/null; then
        step "entangle and entangled ${TAG#v} are already installed in ${BINDIR}: nothing to do."
        info "Re-run with --force to reinstall, or --version X.Y.Z to change versions."
        exit 0
    fi
}

# ── Main ─────────────────────────────────────────────────────────────────────
main() {
    parse_args "$@"

    if [ "$(id -u 2>/dev/null || echo 1000)" = "0" ] && [ "$ALLOW_ROOT" -ne 1 ]; then
        die "refusing to run as root.
  Installing as root writes binaries owned by root into a shared prefix and is
  rarely what you want. Re-run as your normal user, or pass --allow-root if you
  really mean it (e.g. in a container image build)."
    fi

    OS="$(detect_os)"
    ARCH="$(detect_arch)"
    TARGET="$(target_triple "$OS" "$ARCH")"
    BINDIR="$(resolve_bindir "$PREFIX")"

    require_downloader

    if [ -n "$VERSION" ]; then
        TAG="$(normalize_tag "$VERSION")"
    else
        step "Resolving the latest release of ${REPO}"
        if TAG="$(resolve_latest_tag)"; then
            :
        elif [ "$DRY_RUN" -eq 1 ]; then
            TAG="vX.Y.Z"
            warn "could not resolve the latest tag (offline?) — using a placeholder for the dry run"
        else
            die "could not resolve a release to download.

  ${REPO} has no published releases yet, so this script — which only
  ever installs prebuilt release tarballs — has nothing to fetch. That is
  expected right now, not a bug in the script or your network.

  Two install paths DO work today (full details in docs/install.md):

    1. From source — needs a Rust toolchain (1.91+), no release required:
         git clone https://github.com/${REPO}
         cd Entanglement
         ./scripts/bootstrap.sh

    2. Docker — needs no Rust toolchain, builds in the image:
         git clone https://github.com/${REPO}
         cd Entanglement
         docker compose -f docker/docker-compose.yml up --build

  If a release has since been cut and you are merely offline or behind a proxy
  that blocks the redirect, pass the version explicitly:
         install.sh --version X.Y.Z
  Published releases: ${RELEASES_URL}"
        fi
    fi

    NAME="${PROJECT}-${TAG}-${TARGET}"
    TARBALL="${NAME}.tar.gz"
    TARBALL_URL="${RELEASES_URL}/download/${TAG}/${TARBALL}"
    SHA_URL="${TARBALL_URL}.sha256"

    info ""
    info "  platform    ${OS}/${ARCH}  (target ${TARGET})"
    info "  version     ${TAG}"
    info "  tarball     ${TARBALL_URL}"
    info "  checksum    ${SHA_URL}"
    if have cosign; then
        info "  signature   ${TARBALL_URL}.sigstore (checked with cosign)"
    else
        info "  signature   not checked: cosign is not installed"
    fi
    info "  install to  ${BINDIR}/entangle, ${BINDIR}/entangled"
    info ""

    if [ "$DRY_RUN" -eq 1 ]; then
        step "Dry run — nothing downloaded, nothing written."
        info "Would download the tarball and its .sha256, verify the digest (and the"
        info "signature, with cosign), then install ${NAME}/{entangle,entangled}"
        info "into ${BINDIR}."
        exit 0
    fi

    # ── Writability: never escalate silently ────────────────────────────────
    lock="${BINDIR}/.entangle-install.lock"
    lock_error="${lock} exists: another install is running, or an earlier one was killed.
  If none is running, check 'entangle --version' and 'entangled --version'. If one of
  them fails or is wrong, copy the files in ${lock}/previous back into
  ${BINDIR}. Then remove ${lock} and run this script again."
    if [ -d "$BINDIR" ]; then
        if [ ! -w "$BINDIR" ]; then
            # A complete installation in a read-only prefix needs no change.
            exit_if_installed
            die "${BINDIR} exists but is not writable by $(id -un 2>/dev/null || echo "this user").
  Either re-run with a writable prefix:
      install.sh --prefix \"\$HOME/.local\"
  or install there yourself with elevated privileges (this script will not call sudo):
      sudo install.sh --prefix $(dirname "$BINDIR") --allow-root"
        fi
    else
        parent="$(dirname "$BINDIR")"
        while [ ! -d "$parent" ] && [ "$parent" != "/" ]; do parent="$(dirname "$parent")"; done
        [ -w "$parent" ] || die "cannot create ${BINDIR}: ${parent} is not writable.
  Pick a writable prefix (e.g. --prefix \"\$HOME/.local\") — this script will not call sudo."
        mkdir -p "$BINDIR"
    fi

    trap cleanup EXIT
    # No signal may arrive between creating the lock and recording that it is ours.
    trap '' HUP INT TERM
    if mkdir -m 700 "$lock" 2>/dev/null; then STAGE="$lock"; fi
    trap_signals
    [ -n "$STAGE" ] || die "$lock_error"
    exit_if_installed

    TMPDIR_INSTALL="$(mktemp -d 2>/dev/null || mktemp -d -t entangle-install)"

    # ── Download ────────────────────────────────────────────────────────────
    step "Downloading ${TARBALL}"
    fetch "$TARBALL_URL" "${TMPDIR_INSTALL}/${TARBALL}" ||
        die "download failed: ${TARBALL_URL}
  Is ${TAG} published for ${TARGET}? See ${RELEASES_URL}
  If that page is empty, no release exists yet — build from source with
  ./scripts/bootstrap.sh, or use Docker. See docs/install.md."

    step "Downloading ${TARBALL}.sha256"
    fetch "$SHA_URL" "${TMPDIR_INSTALL}/${TARBALL}.sha256" ||
        die "checksum file missing: ${SHA_URL}
  Refusing to install an unverified archive."

    # ── Verify BEFORE extracting ────────────────────────────────────────────
    step "Verifying SHA-256"
    expected="$(awk 'NR==1 { print $1 }' "${TMPDIR_INSTALL}/${TARBALL}.sha256")"
    if ! printf '%s' "$expected" | LC_ALL=C grep -Eq '^[0-9a-fA-F]{64}$'; then
        die "malformed checksum file (${SHA_URL}) — refusing to install."
    fi
    actual="$(sha256_of "${TMPDIR_INSTALL}/${TARBALL}")"
    # Assignments, not substitutions inside the test: a failing tr must stop the
    # script rather than compare two empty strings.
    expected="$(lower "$expected")"
    actual="$(lower "$actual")"
    if [ "$actual" != "$expected" ]; then
        rm -f "${TMPDIR_INSTALL}/${TARBALL}"
        die "SHA-256 MISMATCH for ${TARBALL} — the download was corrupted or tampered with.
    expected: ${expected}
    actual:   ${actual}
  The archive has been deleted and NOTHING was extracted or installed.
  Please report this at https://github.com/${REPO}/security/advisories/new"
    fi
    info "    ok: ${actual}"
    verify_signature "${TMPDIR_INSTALL}/${TARBALL}"

    # ── Extract ─────────────────────────────────────────────────────────────
    step "Extracting"
    mkdir -p "${TMPDIR_INSTALL}/x"
    tar -xzf "${TMPDIR_INSTALL}/${TARBALL}" -C "${TMPDIR_INSTALL}/x" ||
        die "failed to extract ${TARBALL}"

    # ── Stage ───────────────────────────────────────────────────────────────
    # On the destination filesystem, so that the version check also works when
    # /tmp is mounted noexec, and so that the final rename is atomic.
    mkdir "$STAGE/new" "$STAGE/previous"
    for bin in entangle entangled; do
        src="${TMPDIR_INSTALL}/x/${NAME}/${bin}"
        if [ ! -f "$src" ]; then
            src="$(find "${TMPDIR_INSTALL}/x" -type f -name "$bin" 2>/dev/null | head -n 1 || true)"
        fi
        [ -n "$src" ] && [ -f "$src" ] || die "'${bin}' not found inside ${TARBALL} — unexpected archive layout."
        cp "$src" "$STAGE/new/$bin"
        chmod 0755 "$STAGE/new/$bin"
    done

    step "Verifying the new binaries"
    for bin in entangle entangled; do
        if ! ver_out="$(reports_version "$STAGE/new/$bin" "$bin")"; then
            die "the new ${bin} failed its version check: ${ver_out}
  Nothing was replaced. The tarball may be for a different libc or architecture.
  Detected: ${OS}/${ARCH} -> ${TARGET}"
        fi
        info "    ${ver_out}"
    done

    # ── Replace ─────────────────────────────────────────────────────────────
    for bin in entangle entangled; do
        destination="$BINDIR/$bin"
        if [ -d "$destination" ]; then
            die "cannot replace the directory ${destination} with an executable"
        elif [ -f "$destination" ] || [ -L "$destination" ]; then
            ln -P "$destination" "$STAGE/previous/$bin" 2>/dev/null ||
                cp -pP "$destination" "$STAGE/previous/$bin"
        elif [ -e "$destination" ]; then
            die "cannot replace ${destination}: it is not a regular file"
        fi
    done

    step "Installing into ${BINDIR}"
    PUBLISHING=1
    for bin in entangle entangled; do
        mv -f "$STAGE/new/$bin" "$BINDIR/$bin" || die "could not install ${BINDIR}/$bin"
    done
    PUBLISHING=0
    info "    ${BINDIR}/entangle"
    info "    ${BINDIR}/entangled"

    # ── PATH advice ─────────────────────────────────────────────────────────
    case ":${PATH}:" in
    *":${BINDIR}:"*)
        resolved="$(command -v entangle 2>/dev/null || true)"
        if [ -n "$resolved" ] && [ "$resolved" != "${BINDIR}/entangle" ]; then
            warn "another 'entangle' earlier on your PATH will win: ${resolved}"
        fi
        ;;
    *)
        info ""
        warn "${BINDIR} is not on your PATH. Add it, e.g.:"
        info "    echo 'export PATH=\"${BINDIR}:\$PATH\"' >> ~/.profile"
        info "    export PATH=\"${BINDIR}:\$PATH\"   # for this shell"
        ;;
    esac

    cat >&2 <<EOF

Entanglement ${TAG#v} installed.

Next steps:
  entangle init          # generate an Ed25519 identity + ~/.entangle/config.toml
                         # (add --non-interactive to accept the defaults)
  entangled run          # start the daemon in the foreground
  entangle doctor        # health check: identity, config, keyring, daemon

Then, in another terminal:
  entangle mesh status
  entangle plugins list

Shell completions:
  entangle completions bash   # also zsh, fish, powershell, elvish

Run it as a service (Linux):
  packaging/entangled.service — hardened systemd unit; see docs/install.md.

To check a downloaded tarball yourself, from a repository checkout (needs cosign):
  curl -fsSLO ${TARBALL_URL}
  curl -fsSLO ${TARBALL_URL}.sha256
  curl -fsSLO ${TARBALL_URL}.b3
  curl -fsSLO ${TARBALL_URL}.sigstore
  ./scripts/verify-release.sh ${TARBALL}
If the release has a ${TARBALL}.ed25519 file, download it too.
EOF

    # Last, so that it is not lost above the next steps.
    if [ "$SIGNATURE_CHECKED" -eq 1 ]; then
        info ""
        info "Verified before install: SHA-256 checksum and cosign signature."
    else
        info ""
        warn_checksum_only
    fi
}

main "$@"
