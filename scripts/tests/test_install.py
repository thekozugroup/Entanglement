#!/usr/bin/env python3
"""scripts/install.sh: verification, the replace transaction and its rollback.

curl, cosign and (for failure injection) mv are stubs, so no network is used.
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
    "mkdir", "mktemp", "mv", "rm", "tar", "tr", "uname",
)

CURL = r"""#!/bin/sh
set -eu
[ "$#" -eq 7 ]
[ "$1 $2 $3 $4 $5" = "-fsSL --proto =https --tlsv1.2 -o" ]
printf '%s\n' "$7" >> "$FIXTURE_REQUESTS"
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

    def install(self, *args, expected=0, locked=False, **env):
        command = ["/bin/sh", str(INSTALLER), "--version", TAG, "--prefix", str(self.prefix), *args]
        if os.getuid() == 0:
            command.append("--allow-root")
        run = subprocess.run(
            command,
            env={**self.env, **env},
            capture_output=True,
            text=True,
            timeout=60,
            # A shell cannot trap a signal that was ignored when it started,
            # which is the case for SIGINT in a background test run.
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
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
        self.assertIn("already installed", self.install())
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

    def test_rejected_signature_installs_nothing(self):
        self.with_cosign()
        self.previous()
        before = self.pair()
        stderr = self.install(expected=1, FIXTURE_COSIGN_EXIT="1")
        self.assertIn("cosign did not verify", stderr)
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
        for name, status in (("HUP", 129), ("INT", 130), ("TERM", 143)):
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
