#!/usr/bin/env python3
"""scripts/verify-release.sh fails whenever it cannot check what it claims.

cosign, b3sum and entangle are stubs. The run of the real `entangle release
verify` is in crates/entangle-cli/tests/install.rs.
"""

from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile
import unittest

from shell_fixture import tool_directory, write_executable

VERIFY = Path(__file__).resolve().parents[1] / "verify-release.sh"
NAME = "entanglement-v1.2.3-x86_64-unknown-linux-gnu.tar.gz"
ISSUER = "https://token.actions.githubusercontent.com"


def identity(tag):
    return f"https://github.com/thekozugroup/Entanglement/.github/workflows/release.yml@refs/tags/{tag}"


# A bundle here holds the certificate identity and the digest it signs, and the
# name of the field with the certificate. The stub rejects any other identity or
# content, as cosign does.
COSIGN = r"""#!/bin/sh
set -eu
if [ "$*" = version ]; then
    printf 'cosign\n\nGitVersion:    %s\nGitCommit:     0\n' "${FIXTURE_COSIGN_VERSION:-v2.4.2}"
    exit 0
fi
[ "$#" -eq 8 ]
[ "$1" = verify-blob ] && [ "$2" = --bundle ] && [ "$4" = --certificate-identity ]
[ "$6" = --certificate-oidc-issuer ] && [ "$7" = "https://token.actions.githubusercontent.com" ]
{ read -r signed_identity; read -r signed_digest; } < "$3"
[ "$5" = "$signed_identity" ] || { echo "no matching identity" >&2; exit 1; }
actual=$(sha256sum < "$8" 2>/dev/null || shasum -a 256 < "$8")
[ "${actual%% *}" = "$signed_digest" ] || { echo "signature does not match" >&2; exit 1; }
"""

# The stub "BLAKE3" is SHA-256: the script only compares digests.
B3SUM = r"""#!/bin/sh
sha256sum 2>/dev/null || shasum -a 256
"""

ENTANGLE = r"""#!/bin/sh
printf '%s\n' "$*" >> "$FIXTURE_ENTANGLE_LOG"
printf '%s\n' "${FIXTURE_ENTANGLE_ERROR:-}" >&2
exit "${FIXTURE_ENTANGLE_EXIT:-0}"
"""


class VerifyRelease(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="entangle verify ")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.tools = tool_directory(
            self.work / "tools", ("awk", "bash"), ("sha256sum", "shasum")
        )
        self.stubs = self.work / "stubs"
        self.stubs.mkdir()
        write_executable(self.stubs / "cosign", COSIGN)
        self.log = self.work / "entangle.log"
        self.downloads = self.work / "down loads"
        self.downloads.mkdir()
        self.tarball = self.release(NAME, "v1.2.3")

    def release(self, name, tag, content=b"release bytes"):
        tarball = self.downloads / name
        tarball.write_bytes(content)
        digest = sha256(content).hexdigest()
        self.sidecar(tarball, ".sha256").write_text(f"{digest}  {name}\n")
        self.sidecar(tarball, ".sigstore").write_text(
            f'{identity(tag)}\n{digest}\n"certificate"\n'
        )
        return tarball

    @staticmethod
    def sidecar(tarball, suffix):
        return tarball.with_name(tarball.name + suffix)

    def verify(self, *args, ok, cwd=None, **env):
        run = subprocess.run(
            [str(self.tools / "bash"), str(VERIFY), *map(str, args or (self.tarball,))],
            cwd=cwd or self.work,
            env={
                "HOME": str(self.work),
                "PATH": f"{self.stubs}:{self.tools}",
                "FIXTURE_ENTANGLE_LOG": str(self.log),
                **env,
            },
            capture_output=True,
            text=True,
            timeout=60,
        )
        output = run.stdout + run.stderr
        self.assertEqual(run.returncode == 0, ok, output)
        self.assertEqual("✓" in run.stdout, ok, output)
        return output

    def entangle_calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_signed_release_passes_and_names_what_was_not_checked(self):
        output = self.verify(ok=True)
        self.assertIn("verified for v1.2.3: SHA-256, cosign signature", output)
        self.assertIn("NOT checked: Ed25519", output)

    def test_missing_cosign_fails(self):
        (self.stubs / "cosign").unlink()
        self.assertIn("cosign is not installed", self.verify(ok=False))

    def test_too_old_cosign_is_named(self):
        for version in ("v2.4.1", "v2.4.0", "v1.13.6"):
            output = self.verify(ok=False, FIXTURE_COSIGN_VERSION=version)
            self.assertIn(f"cosign {version[1:]} is too old", output)
            self.assertIn("2.4.2 or newer", output)
        for version in ("v2.4.10", "v2.10.0", "v3.0.2", "devel"):
            self.verify(ok=True, FIXTURE_COSIGN_VERSION=version)

    def test_malformed_checksum_file_fails(self):
        for content in ("", "abc\n", "<html>not found</html>\n", "0" * 63 + "g\n"):
            with self.subTest(content=content):
                self.sidecar(self.tarball, ".sha256").write_text(content)
                self.assertIn("malformed checksum file", self.verify(ok=False))

    def test_empty_values_are_refused(self):
        for option in ("--release-key", "--tag"):
            output = self.verify(option, "", self.tarball, ok=False)
            self.assertIn(f"{option} needs a value", output)

    def test_missing_bundle_or_checksum_fails(self):
        self.sidecar(self.tarball, ".sigstore").unlink()
        self.assertIn("missing", self.verify(ok=False))
        self.release(NAME, "v1.2.3")
        self.sidecar(self.tarball, ".sha256").unlink()
        self.assertIn("missing", self.verify(ok=False))

    def test_bundle_without_a_certificate_fails(self):
        bundle = self.sidecar(self.tarball, ".sigstore")
        good = bundle.read_text()
        for bad in (
            good.replace("certificate", "cert"),
            good + '"CERT"\n',
            good + '"\\u0063ert"\n',
            good + '"publicKey"\n',
        ):
            with self.subTest(bundle=bad):
                bundle.write_text(bad)
                self.assertIn("carries no certificate", self.verify(ok=False))

    def test_changed_tarball_fails(self):
        self.tarball.write_bytes(b"other bytes")
        self.assertIn("SHA-256 mismatch", self.verify(ok=False))
        digest = sha256(b"other bytes").hexdigest()
        self.sidecar(self.tarball, ".sha256").write_text(digest + "\n")
        self.assertIn("cosign did not verify", self.verify(ok=False))

    def test_checksum_file_cannot_point_at_another_file(self):
        other = self.downloads / "other"
        other.write_bytes(b"good bytes")
        self.sidecar(self.tarball, ".sha256").write_text(
            f"{sha256(b'good bytes').hexdigest()}  other\n"
        )
        self.assertIn("SHA-256 mismatch", self.verify(NAME, ok=False, cwd=self.downloads))

    def test_relative_path_from_another_directory(self):
        self.verify(f"down loads/{NAME}", ok=True)

    def test_renamed_older_release_fails(self):
        # Valid bytes, checksum and signature of v1.2.3 under the name of v2.0.0.
        renamed = self.release(NAME.replace("1.2.3", "2.0.0"), "v1.2.3")
        self.assertIn("cosign did not verify", self.verify(renamed, ok=False))

    def test_tag_comes_from_the_name_or_the_option(self):
        download = self.release("download.tar.gz", "v1.2.3")
        self.assertIn("cannot tell which release", self.verify(download, ok=False))
        self.verify("--tag", "v1.2.3", download, ok=True)
        self.assertIn("cosign did not verify", self.verify("--tag", "v1.2.4", download, ok=False))
        self.assertIn("not a release tag", self.verify("--tag", "v1.*.3", download, ok=False))
        self.assertIn("does not match", self.verify("--tag", "v1.2.4", self.tarball, ok=False))

    def test_prerelease_name(self):
        candidate = self.release(NAME.replace("1.2.3", "1.2.3-rc.1"), "v1.2.3-rc.1")
        self.assertIn("verified for v1.2.3-rc.1", self.verify(candidate, ok=True))

    def test_blake3(self):
        sidecar = self.sidecar(self.tarball, ".b3")
        sidecar.write_text(sha256(b"release bytes").hexdigest() + "\n")
        self.assertIn("BLAKE3 was not checked", self.verify(ok=True))
        write_executable(self.stubs / "b3sum", B3SUM)
        self.assertIn("SHA-256, BLAKE3, cosign", self.verify(ok=True))
        sidecar.write_text("0" * 64 + "\n")
        self.assertIn("BLAKE3 mismatch", self.verify(ok=False))

    def test_ed25519_signature_is_checked_with_entangle(self):
        self.sidecar(self.tarball, ".ed25519").write_text("signature\n")
        write_executable(self.stubs / "entangle", ENTANGLE)
        output = self.verify("--release-key", "ab", self.tarball, ok=True)
        self.assertIn("Ed25519 release signature", output)
        self.assertNotIn("NOT checked", output)
        self.assertEqual(
            self.entangle_calls(),
            [f"release verify {self.tarball} --tag v1.2.3 --release-key ab"],
        )
        self.assertIn("'entangle release verify' failed", self.verify(ok=False, FIXTURE_ENTANGLE_EXIT="1"))

    def test_entangle_can_be_named_in_the_environment(self):
        self.sidecar(self.tarball, ".ed25519").write_text("signature\n")
        trusted = self.work / "trusted entangle"
        write_executable(trusted, ENTANGLE)
        output = self.verify(ok=True, ENTANGLE=str(trusted))
        self.assertNotIn("NOT checked", output)
        self.assertEqual(len(self.entangle_calls()), 1)

    def test_says_when_the_ed25519_signature_is_not_checked(self):
        write_executable(self.stubs / "entangle", ENTANGLE)
        self.assertIn(f"there is no {self.tarball}.ed25519", self.verify(ok=True))
        self.assertEqual(self.entangle_calls(), [])
        (self.stubs / "entangle").unlink()
        self.sidecar(self.tarball, ".ed25519").write_text("signature\n")
        output = self.verify(ok=True)
        self.assertIn("no 'entangle' binary was found", output)
        self.assertIn("NOT checked: Ed25519", output)
        self.assertIn("NOT verified", self.verify("--release-key", "ab", self.tarball, ok=False))

    def test_a_release_keyring_makes_the_ed25519_check_required(self):
        keyring = self.work / ".entangle" / "release-keyring.toml"
        keyring.parent.mkdir()
        keyring.write_text("")
        write_executable(self.stubs / "entangle", ENTANGLE)
        output = self.verify(ok=False)
        self.assertIn("you have a release keyring", output)
        self.assertIn("Every published release has this file", output)
        output = self.verify("--without-release-key", self.tarball, ok=True)
        self.assertIn("NOT checked: Ed25519", output)
        self.sidecar(self.tarball, ".ed25519").write_text("signature\n")
        self.assertNotIn("NOT checked", self.verify(ok=True))
        (self.stubs / "entangle").unlink()
        self.assertIn("no 'entangle' binary was found", self.verify(ok=False))

    def test_the_ed25519_check_can_be_left_out_only_explicitly(self):
        self.sidecar(self.tarball, ".ed25519").write_text("signature\n")
        write_executable(self.stubs / "entangle", ENTANGLE)
        output = self.verify("--without-release-key", self.tarball, ok=True, FIXTURE_ENTANGLE_EXIT="1")
        self.assertIn("NOT checked: Ed25519", output)
        self.assertEqual(self.entangle_calls(), [])
        self.assertIn(
            "exclude each other",
            self.verify("--without-release-key", "--release-key", "ab", self.tarball, ok=False),
        )

    def test_an_unknown_release_key_is_not_reported_as_a_bad_signature(self):
        self.sidecar(self.tarball, ".ed25519").write_text("signature\n")
        write_executable(self.stubs / "entangle", ENTANGLE)
        error = "ENTANGLE-E0843: release key 00 is not in the release keyring"
        output = self.verify(ok=False, FIXTURE_ENTANGLE_EXIT="1", FIXTURE_ENTANGLE_ERROR=error)
        self.assertIn(error, output)
        self.assertIn("is not a release key you trust", output)
        self.assertIn("entangle release key add", output)


if __name__ == "__main__":
    unittest.main()
