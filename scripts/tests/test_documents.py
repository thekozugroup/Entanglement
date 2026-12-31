#!/usr/bin/env python3
"""Shell blocks in the documents that must stop when a check fails.

They are run as written, with stubs for every program that they call.
"""

from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from shell_fixture import tool_directory, write_executable

ROOT = Path(__file__).resolve().parents[2]

# Logs its name and arguments. Calls that match the pattern FIXTURE_FAIL fail.
STUB = r"""#!/bin/sh
printf '%s\n' "${0##*/} $*" >> "$FIXTURE_LOG"
case "${0##*/} $*" in ${FIXTURE_FAIL:-}) exit 1 ;; esac
"""

def shell_block(document, contained):
    """The one shell block of `document` that contains the given text."""
    text = (ROOT / document).read_text()
    blocks = [b for b in re.findall(r"^```(?:ba)?sh\n(.*?)^```", text, re.M | re.S) if contained in b]
    if len(blocks) != 1:
        raise AssertionError(f"{document} has {len(blocks)} blocks with {contained!r}")
    return blocks[0]


class Documents(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="entangle documents ")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        (self.work / "scripts").mkdir()
        self.tools = tool_directory(self.work / "tools", ("bash", "cut", "mkdir", "touch"))
        self.log = self.work / "log"

    def stub(self, *names):
        for name in names:
            write_executable(self.tools / name, STUB)

    def run_block(self, block, **env):
        """Run it like a pasted block (no `set -e`); return the stubs called."""
        self.log.write_text("")
        subprocess.run(
            [str(self.tools / "bash"), "-c", block],
            cwd=self.work,
            env={"HOME": str(self.work), "PATH": str(self.tools), "FIXTURE_LOG": str(self.log), **env},
            capture_output=True,
            timeout=60,
        )
        return self.log.read_text().splitlines()

    def test_manual_install_stops_when_the_verification_fails(self):
        self.stub("curl", "tar", "install")
        write_executable(self.work / "scripts" / "verify-release.sh", STUB)
        block = shell_block("docs/install.md", "tar -xzf")
        calls = self.run_block(block)
        programs = [call.split()[0] for call in calls]
        self.assertEqual(programs, ["curl"] * 5 + ["verify-release.sh", "tar", "install", "install"])
        self.assertTrue((self.work / ".local/bin").is_dir())
        for suffix in (".sha256", ".b3", ".sigstore", ".ed25519"):
            self.assertTrue(any(call.endswith(f".tar.gz{suffix}") for call in calls), suffix)
        # Without the .ed25519 file verify-release.sh can succeed, so the failed
        # download itself has to stop the block.
        for last, failing in enumerate(calls):
            with self.subTest(failing=failing):
                self.assertEqual(self.run_block(block, FIXTURE_FAIL=failing), calls[: last + 1])

    def test_the_archives_are_checked_before_the_custodians_sign(self):
        # What `presign` refuses is tested in scripts/release/tests/test_promote.py.
        self.stub("git", "python3")
        document = "docs/release/publishing.md"
        check = shell_block(document, "promote.py presign")
        sign = shell_block(document, "entangle release sign")
        text = (ROOT / document).read_text()
        self.assertLess(text.index(check), text.index(sign))
        self.assertNotIn("release download", text)
        calls = ["git switch main", "git pull --ff-only"]
        presign = (
            "python3 scripts/release/promote.py presign --tag v0.1.0 "
            f"--directory {self.work}/v0.1.0"
        )
        self.assertEqual(self.run_block(check), [*calls, presign])
        # An old copy of the script must not decide.
        for last, failing in enumerate(calls):
            with self.subTest(failing=failing):
                self.assertEqual(self.run_block(check, FIXTURE_FAIL=failing), calls[: last + 1])
        self.assertIn("cd ~/v0.1.0/assets", sign)


if __name__ == "__main__":
    unittest.main()
