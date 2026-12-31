#!/usr/bin/env python3
"""scripts/install.sh: verification, the replace transaction and its rollback.

curl, wget, cosign and (for failure injection) mv are stubs, so no network is used.
"""

from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tarfile
import tempfile
import unittest

from shell_fixture import tool_directory, write_executable

INSTALLER = Path(__file__).resolve().parents[1] / "install.sh"
TAG = "v1.2.3"
ASSET = f"entanglement-{TAG}-x86_64-unknown-linux-gnu"
NAMES = ("entangle", "entangled")
IDENTITY = (
    "https://github.com/thekozugroup/Entanglement/.github/workflows/release.yml@refs/tags/" + TAG
)
ISSUER = "https://token.actions.githubusercontent.com"
TOOLS = (
    "awk", "cat", "chmod", "cmp", "cp", "dirname", "find", "grep", "gzip", "head", "id", "ln",
    "ls", "mkdir", "mktemp", "mv", "rm", "tar", "tr", "uname",
)

CURL = r"""#!/bin/sh
set -eu
latest=https://github.com/thekozugroup/Entanglement/releases/latest
if [ "$#" -eq 9 ]; then
    [ "$*" = "-fsSL --proto =https --tlsv1.2 -o /dev/null -w %{url_effective} $latest" ]
    [ -n "${FIXTURE_LATEST:-}" ] || { echo "curl: (6) fixture: no such host" >&2; exit 6; }
    printf %s "$FIXTURE_LATEST"
    exit 0
fi
[ "$#" -eq 7 ]
[ "$1 $2 $3 $4 $5" = "-fsSL --proto =https --tlsv1.2 -o" ]
printf '%s\n' "$7" >> "$FIXTURE_REQUESTS"
if [ -n "${FIXTURE_LOCK:-}" ]; then ls -ld "$FIXTURE_LOCK" > "$FIXTURE_LOCK.mode"; fi
if [ -n "${FIXTURE_SIGNAL:-}" ]; then
    # The parent of this stub is the installer.
    kill -s "$FIXTURE_SIGNAL" "$PPID"
fi
base="https://github.com/thekozugroup/Entanglement/releases/download/v1.2.3/${FIXTURE_ARCHIVE##*/}"
case "$7" in
    "$base") cp "$FIXTURE_ARCHIVE" "$6" ;;
    "$base.sha256") cp "$FIXTURE_ARCHIVE.sha256" "$6" ;;
    "$base.sigstore") cp "$FIXTURE_ARCHIVE.sigstore" "$6" ;;
    *) exit 22 ;;
esac
"""

# Answers every request with one redirect, as GitHub does for release files. Like
# wget it exits with 8 for a redirect that it was told not to follow.
WGET = r"""#!/bin/sh
set -eu
[ "$1 $2 $3" = "-nv -S --max-redirect=0" ]
for url; do :; done
printf '%s\n' "$url" >> "$FIXTURE_REQUESTS"
host=https://files.example
case "$url" in
    */releases/latest) to="$FIXTURE_LATEST" ;;
    https://github.com/*/releases/download/*) to="${FIXTURE_WGET_HOST:-$host}/${url##*/}" ;;
    */releases/tag/*) exit 0 ;;
    */"${FIXTURE_ARCHIVE##*/}"*) cp "${FIXTURE_ARCHIVE%/*}/${url##*/}" "$5"; exit 0 ;;
    *) exit 4 ;;
esac
printf '  HTTP/1.1 302 Found\r\n  location: %s\r\n' "$to" >&2
exit 8
"""

MV = r"""#!/bin/sh
set -eu
case "$2" in
    */.entangle-install.lock/new/entangled)
        case "${FIXTURE_FAILURE:-}" in publish|restore) exit 1 ;; esac
        ;;
    */.entangle-install.lock/previous/entangle)
        [ "${FIXTURE_FAILURE:-}" != restore ] || exit 1
        ;;
    */.entangle-install.lock/new/entangle)
        if [ "${FIXTURE_FAILURE:-}" = interrupt ]; then
            "$FIXTURE_REAL_MV" "$@"
            kill -s TERM "$PPID"
            exit 0
        fi
        ;;
esac
exec "$FIXTURE_REAL_MV" "$@"
"""

# Accepts only the exact arguments, then answers with FIXTURE_COSIGN_EXIT.
COSIGN = r"""#!/bin/sh
set -eu
if [ "$*" = version ]; then
    printf 'cosign\n\nGitVersion:    %s\nGitCommit:     0\n' "${FIXTURE_COSIGN_VERSION:-v2.4.2}"
    exit 0
fi
[ "$#" -eq 8 ]
[ "$1" = verify-blob ] && [ "$2" = --bundle ]
[ "$(cat "$3")" = '{"certificate":"fixture"}' ]
[ "$4" = --certificate-identity ] && [ "$5" = "$EXPECT_IDENTITY" ]
[ "$6" = --certificate-oidc-issuer ] && [ "$7" = "$EXPECT_ISSUER" ]
cmp -s "$8" "$FIXTURE_ARCHIVE"
echo verified >> "$FIXTURE_COSIGN_LOG"
exit "${FIXTURE_COSIGN_EXIT:-0}"
"""


def binary(name, version, release):
    """A stand-in binary; `release` only makes old and new files differ."""
    if version is None:
        return b"#!/bin/sh\nprintf 'fixture could not start\\n' >&2\nexit 126\n"
    return f"#!/bin/sh\n# {release}\nprintf '%s\\n' '{name} {version}'\n".encode()


class Installer(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="entangle installer ")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.prefix = self.work / "install here"
        self.bin = self.prefix / "bin"
        self.lock = self.bin / ".entangle-install.lock"
        self.tmp = self.work / "tmp"
        self.tmp.mkdir()
        self.tools = tool_directory(self.work / "tools", TOOLS, ("sha256sum", "shasum"))
        self.stubs = self.work / "stubs"
        self.stubs.mkdir()
        write_executable(self.stubs / "curl", CURL)
        write_executable(self.stubs / "mv", MV)
        # The same result for root and for another user. The test of the root
        # check replaces it.
        write_executable(self.stubs / "id", "#!/bin/sh\necho 1000\n")
        self.archive = self.work / (ASSET + ".tar.gz")
        self.requests = self.work / "requests"
        self.cosign_log = self.work / "cosign.log"
        self.env = {
            "HOME": str(self.work),
            "TMPDIR": str(self.tmp),
            "PATH": f"{self.stubs}{os.pathsep}{self.tools}",
            "ENTANGLE_INSTALL_OS": "linux",
            "ENTANGLE_INSTALL_ARCH": "x86_64",
            "FIXTURE_ARCHIVE": str(self.archive),
            "FIXTURE_REQUESTS": str(self.requests),
            "FIXTURE_COSIGN_LOG": str(self.cosign_log),
            "FIXTURE_REAL_MV": shutil.which("mv"),
            "EXPECT_IDENTITY": IDENTITY,
            "EXPECT_ISSUER": ISSUER,
        }
        self.package()

    # ── fixtures ──

    def sidecar(self, suffix):
        return self.archive.with_name(self.archive.name + suffix)

    def package(self, daemon="1.2.3", include_daemon=True):
        with tarfile.open(self.archive, "w:gz") as archive:
            for name in NAMES if include_daemon else NAMES[:1]:
                data = binary(name, daemon if name == "entangled" else "1.2.3", "new")
                member = tarfile.TarInfo(f"{ASSET}/{name}")
                member.mode = 0o755
                member.size = len(data)
                archive.addfile(member, BytesIO(data))
        digest = sha256(self.archive.read_bytes()).hexdigest()
        self.sidecar(".sha256").write_text(f"{digest}  {self.archive.name}\n")
        self.sidecar(".sigstore").write_text('{"certificate":"fixture"}\n')

    def with_cosign(self):
        write_executable(self.stubs / "cosign", COSIGN)

    def previous(self, version="1.2.2"):
        self.bin.mkdir(parents=True)
        for name in NAMES:
            write_executable(self.bin / name, binary(name, version, "old").decode())

    def pair(self):
        return tuple((self.bin / name).read_bytes() for name in NAMES)

    def new_pair(self):
        return tuple(binary(name, "1.2.3", "new") for name in NAMES)

    def install(self, *args, expected=0, locked=False, version=("--version", TAG), **env):
        command = ["/bin/sh", str(INSTALLER), *version, "--prefix", str(self.prefix), *args]
        run = subprocess.run(
            command,
            env={**self.env, **env},
            capture_output=True,
            text=True,
            timeout=60,
            # A shell cannot trap a signal that was ignored when it started,
            # which is the case for SIGINT and SIGQUIT in a background test run.
            preexec_fn=lambda: [
                signal.signal(number, signal.SIG_DFL) for number in (signal.SIGINT, signal.SIGQUIT)
            ],
        )
        self.assertEqual(run.returncode, expected, run.stdout + run.stderr)
        self.assertEqual(self.lock.exists(), locked, run.stderr)
        self.assertEqual(list(self.tmp.iterdir()), [], "download directory left behind")
        return run.stderr

    def downloads(self):
        return self.requests.read_text().splitlines() if self.requests.exists() else []

    # ── what gets installed ──

    def test_fresh_install(self):
        self.install()
        self.assertEqual(self.pair(), self.new_pair())
        self.assertEqual(sorted(p.name for p in self.bin.iterdir()), list(NAMES))

    def test_skips_only_when_both_binaries_have_the_version(self):
        self.previous("1.2.3")
        stderr = self.install()
        self.assertIn("already installed", stderr)
        self.assertIn("Only their version was checked", stderr)
        self.assertEqual(self.downloads(), [])
        (self.bin / "entangled").unlink()
        self.install()
        self.assertEqual(self.pair(), self.new_pair())
        write_executable(self.bin / "entangled", binary("entangled", "1.2.2", "old").decode())
        self.install()
        self.assertEqual(self.pair(), self.new_pair())

    def test_unusable_release_keeps_the_previous_pair(self):
        self.previous()
        before = self.pair()
        for daemon, include, message in (
            ("1.2.3", False, "'entangled' not found"),
            ("1.2.2", True, "expected 'entangled 1.2.3'"),
            (None, True, "fixture could not start"),
        ):
            with self.subTest(daemon=daemon, include=include):
                self.package(daemon, include)
                self.assertIn(message, self.install(expected=1))
                self.assertEqual(self.pair(), before)

    def test_checksum_mismatch_keeps_the_previous_pair(self):
        self.previous()
        before = self.pair()
        self.sidecar(".sha256").write_text("0" * 64 + "  " + self.archive.name + "\n")
        self.assertIn("SHA-256 MISMATCH", self.install(expected=1))
        self.assertEqual(self.pair(), before)

    def test_malformed_checksum_file_installs_nothing(self):
        for content in ("", "abc\n", "<html>not found</html>\n", "0" * 63 + "g\n"):
            with self.subTest(content=content):
                self.sidecar(".sha256").write_text(content)
                self.assertIn("malformed checksum file", self.install(expected=1))
                self.assertEqual(list(self.bin.iterdir()), [])

    def test_loader_messages_on_stderr_are_not_the_version(self):
        self.previous("1.2.3")
        for name in NAMES:
            program = self.bin / name
            program.write_text(program.read_text() + "echo 'ld.so: ignored' >&2\n")
        self.assertIn("already installed", self.install())

    # ── arguments ──

    def test_root_is_refused_without_the_option(self):
        write_executable(self.stubs / "id", "#!/bin/sh\necho 0\n")
        self.assertIn("refusing to run as root", self.install(expected=1))
        self.assertEqual(self.downloads(), [])
        self.assertFalse(self.bin.exists())
        self.install("--allow-root")
        self.assertEqual(self.pair(), self.new_pair())

    def test_only_a_version_number_is_accepted(self):
        for version in (
            "1.2.3/../..", "1.2.3-a/b", "..", "1.2", "1.2.3 4", "1.2.3\n../x", "x\n1.2.3", "v",
        ):
            with self.subTest(version=version):
                self.assertIn("invalid --version", self.install(expected=1, version=("--version", version)))
                self.assertEqual(self.downloads(), [])

    def test_empty_values_are_refused(self):
        for arguments in (("--version", ""), ("--version=",), ("--version",)):
            with self.subTest(arguments=arguments):
                run = subprocess.run(
                    ["/bin/sh", str(INSTALLER), "--prefix", str(self.prefix), *arguments],
                    env={**self.env, "FIXTURE_LATEST": self.latest(TAG)},
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(run.returncode, 1, run.stderr)
                self.assertIn("--version requires an argument", run.stderr)
        for arguments in (("--prefix", ""), ("--prefix=",)):
            with self.subTest(arguments=arguments):
                self.assertIn("--prefix requires an argument", self.install(*arguments, expected=1))
        self.assertEqual(self.downloads(), [])

    def test_the_lock_directory_is_private(self):
        self.install(FIXTURE_LOCK=str(self.lock))
        mode = self.lock.with_name(self.lock.name + ".mode")
        self.assertTrue(mode.read_text().startswith("drwx------"), mode.read_text())

    # ── the latest release ──

    @staticmethod
    def latest(tag):
        return f"https://github.com/thekozugroup/Entanglement/releases/tag/{tag}"

    def test_latest_release_is_installed(self):
        self.previous()
        stderr = self.install(version=(), FIXTURE_LATEST=self.latest(TAG))
        self.assertIn("Replacing entangle 1.2.2 with 1.2.3\n", stderr)
        self.assertEqual(self.pair(), self.new_pair())

    def test_an_older_latest_release_does_not_replace_a_newer_pair(self):
        for version, newer in (
            ("1.9.0", True), ("1.10.0", True), ("1.2.4-rc.1", True),
            ("1.2.3-rc.1", False), ("0.99.0", False),
        ):
            with self.subTest(installed=version):
                shutil.rmtree(self.prefix, ignore_errors=True)
                self.previous(version)
                before = self.pair()
                stderr = self.install(
                    "--force", expected=int(newer), version=(), FIXTURE_LATEST=self.latest(TAG)
                )
                self.assertIn(version, stderr)
                if newer:
                    self.assertIn(f"entangle {version} is installed, which is newer", stderr)
                self.assertEqual(self.pair(), before if newer else self.new_pair())

    def test_an_older_version_replaces_a_newer_one_when_it_is_named(self):
        self.previous("1.9.0")
        self.assertIn("Replacing entangle 1.9.0 with 1.2.3, which is OLDER", self.install())
        self.assertEqual(self.pair(), self.new_pair())

    def test_a_failed_request_is_not_reported_as_no_release(self):
        stderr = self.install(expected=1, version=())
        self.assertIn("curl: (6) fixture: no such host", stderr)
        self.assertIn("the request for the latest release failed", stderr)
        self.assertNotIn("no published release", stderr)
        releases = self.latest("").removesuffix("/tag/")
        stderr = self.install(expected=1, version=(), FIXTURE_LATEST=releases)
        self.assertIn("has no published release", stderr)
        for other in (self.latest("nightly"), self.latest("v1.2.3;x"), "https://proxy.example/login"):
            stderr = self.install(expected=1, version=(), FIXTURE_LATEST=other)
            self.assertIn("names no release", stderr)
        self.assertEqual(self.downloads(), [])

    # ── wget ──

    def without_curl(self):
        (self.stubs / "curl").unlink()
        write_executable(self.stubs / "wget", WGET)

    def test_wget_follows_redirects_to_https(self):
        self.without_curl()
        self.install(version=(), FIXTURE_LATEST=self.latest(TAG))
        self.assertEqual(self.pair(), self.new_pair())
        self.assertIn(f"https://files.example/{self.archive.name}", self.downloads())

    def test_wget_refuses_a_redirect_to_http(self):
        self.without_curl()
        stderr = self.install(expected=1, FIXTURE_WGET_HOST="http://files.example")
        self.assertIn("refusing the redirect to http://files.example", stderr)
        self.assertEqual(len(self.downloads()), 1)
        stderr = self.install(
            expected=1, version=(), FIXTURE_LATEST=self.latest(TAG).replace("https", "http")
        )
        self.assertIn("refusing the redirect to http://github.com", stderr)
        self.assertEqual(list(self.bin.iterdir()), [])

    # ── signature ──

    def test_without_cosign_says_only_the_checksum_was_verified(self):
        stderr = self.install()
        self.assertIn("ONLY the SHA-256 checksum was verified", stderr)
        self.assertNotIn("and cosign signature", stderr)
        self.assertFalse(any(url.endswith(".sigstore") for url in self.downloads()))

    def test_with_cosign_verifies_the_signature_for_the_tag(self):
        self.with_cosign()
        stderr = self.install()
        self.assertIn("SHA-256 checksum and cosign signature", stderr)
        self.assertNotIn("ONLY the SHA-256", stderr)
        self.assertEqual(self.cosign_log.read_text(), "verified\n")
        self.assertEqual(self.pair(), self.new_pair())

    def test_required_signature_needs_cosign(self):
        for arguments, environment in (
            (("--require-signature",), {}),
            ((), {"ENTANGLE_INSTALL_REQUIRE_SIGNATURE": "1"}),
        ):
            with self.subTest(arguments=arguments):
                stderr = self.install(*arguments, expected=1, **environment)
                self.assertIn("cosign is not on PATH", stderr)
                self.assertEqual(self.downloads(), [])
        self.with_cosign()
        self.assertIn("and cosign signature", self.install("--require-signature"))

    def test_required_signature_does_not_accept_an_installed_version(self):
        self.previous("1.2.3")
        before = self.pair()
        self.assertIn("cosign is not on PATH", self.install("--require-signature", expected=1))
        self.assertEqual(self.downloads(), [])
        self.assertEqual(self.pair(), before)
        self.with_cosign()
        self.assertIn("and cosign signature", self.install("--require-signature"))
        self.assertEqual(self.pair(), self.new_pair())

    def test_printed_verification_steps_are_complete(self):
        lines = [line.strip() for line in self.install().splitlines()]
        url = f"https://github.com/thekozugroup/Entanglement/releases/download/{TAG}/{ASSET}.tar.gz"
        first = lines.index(f"curl -fsSLO {url}")
        self.assertEqual(
            lines[first : first + 6],
            [f"curl -fsSLO {url}{suffix}" for suffix in ("", ".sha256", ".b3", ".sigstore", ".ed25519")]
            + [f"ENTANGLE=TRUSTED ./scripts/verify-release.sh --release-key HEX {ASSET}.tar.gz"],
        )
        explanation = " ".join(lines[first + 6 :])
        for part in (
            "TRUSTED is the path of an 'entangle' you trusted before, not of the one just installed.",
            "HEX is the release public key",
            "replace --release-key HEX by --without-release-key",
        ):
            self.assertIn(part, explanation)
        verifier = INSTALLER.with_name("verify-release.sh").read_text()
        for option in ("--release-key", "--without-release-key"):
            self.assertIn(f"\n    {option})\n", verifier)

    def test_the_sudo_advice_keeps_the_signature_check(self):
        if os.getuid() == 0:
            self.skipTest("root can write to every directory")
        self.bin.mkdir(parents=True)
        self.bin.chmod(0o555)
        self.addCleanup(self.bin.chmod, 0o755)
        self.assertNotIn("--allow-root --require-signature", self.install(expected=1))
        self.with_cosign()
        self.assertIn("--allow-root --require-signature", self.install(expected=1))

    def test_too_old_cosign_is_named_before_the_download(self):
        self.with_cosign()
        for version in ("v2.4.1", "v2.2.4", "v1.13.6"):
            stderr = self.install(expected=1, FIXTURE_COSIGN_VERSION=version)
            self.assertIn(f"cosign {version[1:]} is too old", stderr)
            self.assertIn("2.4.2 or newer", stderr)
        self.assertEqual(self.downloads(), [])
        for version in ("v2.10.0", "v3.0.2", "devel"):
            self.install("--force", FIXTURE_COSIGN_VERSION=version)

    def test_rejected_signature_installs_nothing(self):
        self.with_cosign()
        self.previous()
        before = self.pair()
        stderr = self.install(expected=1, FIXTURE_COSIGN_EXIT="1")
        self.assertIn("cosign did not verify", stderr)
        self.assertIn("found: 2.4.2", stderr)
        self.assertIn("cannot reach Sigstore", stderr)
        self.assertNotIn("Extracting", stderr)
        self.assertEqual(self.pair(), before)

    def test_bundle_without_a_certificate_installs_nothing(self):
        self.with_cosign()
        self.previous()
        before = self.pair()
        for bundle in (
            '{"cert":"key"}',
            '{"certificate":"x","Cert":"key"}',
            '{"certificate":"x","\\u0063ert":"key"}',
            '{"certificate":"x","publicKey":{}}',
        ):
            with self.subTest(bundle=bundle):
                self.sidecar(".sigstore").write_text(bundle)
                stderr = self.install(expected=1)
                self.assertIn("carries no certificate", stderr)
                self.assertNotIn("Extracting", stderr)
                self.assertFalse(self.cosign_log.exists())
                self.assertEqual(self.pair(), before)

    def test_missing_signature_bundle_installs_nothing(self):
        self.with_cosign()
        self.previous()
        before = self.pair()
        self.sidecar(".sigstore").unlink()
        stderr = self.install(expected=1)
        self.assertIn("signature bundle could not be downloaded", stderr)
        self.assertNotIn("Extracting", stderr)
        self.assertEqual(self.pair(), before)

    # ── replacing ──

    def test_failed_replace_restores_the_previous_pair(self):
        self.previous("1.2.3")
        before = self.pair()
        inodes = tuple((self.bin / name).stat().st_ino for name in NAMES)
        self.assertIn("could not install", self.install("--force", expected=1, FIXTURE_FAILURE="publish"))
        self.assertEqual(self.pair(), before)
        self.assertEqual(tuple((self.bin / name).stat().st_ino for name in NAMES), inodes)

    def test_failed_first_install_leaves_no_half_pair(self):
        self.install(expected=1, FIXTURE_FAILURE="publish")
        self.assertEqual(list(self.bin.iterdir()), [])

    def test_symlinked_binary_is_restored_as_a_symlink(self):
        self.previous()
        real = self.work / "elsewhere"
        (self.bin / "entangle").rename(real)
        (self.bin / "entangle").symlink_to(real)
        self.install(expected=1, FIXTURE_FAILURE="publish")
        self.assertEqual(os.readlink(self.bin / "entangle"), str(real))
        self.assertEqual(real.read_bytes(), binary("entangle", "1.2.2", "old"))

    def test_directory_in_place_of_a_binary_is_refused(self):
        self.previous()
        (self.bin / "entangled").unlink()
        (self.bin / "entangled").mkdir()
        before = (self.bin / "entangle").read_bytes()
        self.assertIn("cannot replace the directory", self.install(expected=1))
        self.assertEqual((self.bin / "entangle").read_bytes(), before)
        self.assertEqual(list((self.bin / "entangled").iterdir()), [])

    def test_interrupt_while_replacing_rolls_back(self):
        self.previous()
        before = self.pair()
        self.install(expected=143, FIXTURE_FAILURE="interrupt")
        self.assertEqual(self.pair(), before)

    def test_signal_stops_the_script(self):
        self.previous()
        before = self.pair()
        for name, status in (
            ("HUP", 129), ("INT", 130), ("QUIT", 131), ("PIPE", 141), ("TERM", 143),
        ):
            with self.subTest(signal=name):
                self.requests.unlink(missing_ok=True)
                stderr = self.install(expected=status, FIXTURE_SIGNAL=name)
                self.assertNotIn("Verifying", stderr)
                self.assertEqual(len(self.downloads()), 1)
                self.assertEqual(self.pair(), before)

    def test_failed_restore_keeps_the_previous_files(self):
        self.previous()
        before = self.pair()
        stderr = self.install(expected=1, locked=True, FIXTURE_FAILURE="restore")
        self.assertIn("could not restore the previous installation", stderr)
        self.assertEqual((self.lock / "previous" / "entangle").read_bytes(), before[0])
        self.assertEqual((self.bin / "entangled").read_bytes(), before[1])

    def test_second_run_is_refused_and_leaves_the_lock_alone(self):
        self.previous("1.2.3")
        before = self.pair()
        self.lock.mkdir()
        sentinel = self.lock / "in progress"
        sentinel.write_text("other install")
        self.assertIn("another install is running", self.install("--force", expected=1, locked=True))
        self.assertEqual(sentinel.read_text(), "other install")
        self.assertEqual(self.downloads(), [])
        self.assertEqual(self.pair(), before)


if __name__ == "__main__":
    unittest.main()
