#!/usr/bin/env python3
"""The documented ways to start the daemon run `entangle init` before it.

The daemon reads config.toml when it starts, and without the file it has no
transports. This reads the documents only.
"""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
START = re.compile(r"docker compose .*\bup\b|launchctl bootstrap|systemctl enable --now entangled")
INIT = re.compile(r"entangle .*\binit\b")


def blocks(document):
    text = (ROOT / document).read_text()
    if document.endswith(".plist"):
        return re.findall(r"<!--.*?-->", text, re.S)
    return re.findall(r"^```(?:ba)?sh\n(.*?)^```", text, re.M | re.S)


class FirstStart(unittest.TestCase):
    def test_init_comes_before_the_daemon(self):
        for document, expected in {
            "README.md": 1,
            "docs/install.md": 2,
            "docs/operations.md": 2,
            "docker/README.md": 1,
            "packaging/io.github.thekozugroup.entangled.plist": 1,
        }.items():
            found = 0
            for block in blocks(document):
                lines = block.splitlines()
                start = next((i for i, line in enumerate(lines) if START.search(line)), None)
                if start is None:
                    continue
                found += 1
                with self.subTest(document=document, start=lines[start].strip()):
                    self.assertTrue(any(INIT.search(line) for line in lines[:start]), block)
            self.assertGreaterEqual(found, expected, f"{document}: a start sequence moved")


if __name__ == "__main__":
    unittest.main()
