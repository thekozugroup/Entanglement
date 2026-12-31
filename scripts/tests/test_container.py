#!/usr/bin/env python3
"""docker/Dockerfile: binaries built in one stage must start in the other.

This reads the file only. It does not build the image; the `RUN ... --version`
line makes the build itself fail when a binary cannot start.
"""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


class Dockerfile(unittest.TestCase):
    def setUp(self):
        text = (ROOT / "docker" / "Dockerfile").read_text()
        self.instructions = [
            line.strip()
            for line in text.replace("\\\n", " ").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]

    def test_both_stages_use_the_same_debian_release_and_the_pinned_toolchain(self):
        toolchain = re.search(
            r'^channel\s*=\s*"([^"]+)"', (ROOT / "rust-toolchain.toml").read_text(), re.M
        ).group(1)
        images = [line.split()[1] for line in self.instructions if line.startswith("FROM ")]
        self.assertEqual(len(images), 2, images)
        # A tag can be moved to another image, a digest cannot.
        names = [re.sub(r"@sha256:[0-9a-f]{64}$", "", image) for image in images]
        for name, image in zip(names, images):
            self.assertNotEqual(name, image, "not pinned by digest")
        builder = re.fullmatch(rf"rust:{re.escape(toolchain)}-slim-([a-z]+)", names[0])
        self.assertIsNotNone(builder, images[0])
        self.assertEqual(names[1], f"debian:{builder.group(1)}-slim")

    def test_the_build_runs_both_binaries_as_the_runtime_user(self):
        after_user = self.instructions[self.instructions.index("USER entangle") :]
        runs = " ".join(line for line in after_user if line.startswith("RUN "))
        for name in ("entangle", "entangled"):
            self.assertIn(f"/usr/local/bin/{name} --version", runs)

    def test_copied_binaries_have_an_explicit_mode(self):
        copies = [line for line in self.instructions if line.startswith("COPY --from=builder")]
        self.assertEqual(len(copies), 2, copies)
        for line in copies:
            self.assertIn("--chmod=0755", line)


if __name__ == "__main__":
    unittest.main()
