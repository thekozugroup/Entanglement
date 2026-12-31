#!/usr/bin/env python3
"""docker/: binaries built in one stage must start in the other, and only the
images that the repository names are used.

This reads the files only. It does not build the image; the `RUN ... --version`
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
        digest = "@sha256:[0-9a-f]{64}"  # a tag alone can be moved to another image
        builder = re.fullmatch(rf"rust:{re.escape(toolchain)}-slim-([a-z]+){digest}", images[0])
        self.assertIsNotNone(builder, images[0])
        self.assertRegex(images[1], rf"\Adebian:{builder.group(1)}-slim{digest}\Z")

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


class LocalImage(unittest.TestCase):
    """Docker looks for `name/image` in Docker Hub, where anybody can own `name`."""

    NAME = "localhost/entangle:dev"

    def test_compose_builds_its_image_and_never_pulls_it(self):
        text = (ROOT / "docker" / "docker-compose.yml").read_text()
        self.assertEqual(re.findall(r"^ +image: *(\S+)", text, re.M), [self.NAME])
        self.assertRegex(text, r"(?m)^ +pull_policy: build$")

    def test_documented_commands_never_pull_it(self):
        for document in ("docker/README.md", "docs/install.md", "docs/operations.md"):
            text = (ROOT / document).read_text().replace("\\\n", " ")
            with self.subTest(document=document):
                builds = re.findall(r"^docker build .*-t (\S+)", text, re.M)
                self.assertEqual(builds, [self.NAME])
                runs = re.findall(r"^docker run .*$", text, re.M)
                self.assertTrue(runs)
                for run in runs:
                    self.assertIn(" --pull=never ", run)
                    self.assertIn(f" {self.NAME}", run)


class RestartAfterInit(unittest.TestCase):
    """The daemon reads config.toml only when it starts."""

    # `entangle init` for a daemon that runs as a service, and its restart.
    SERVICES = (
        (r"docker exec .*\bentangle init\b", "docker restart entangled"),
        (r"sudo -u entangle .*\bentangle init\b", "sudo systemctl restart entangled"),
    )
    EXPECTED = {
        "docker/README.md": ["docker restart entangled"],
        "docs/install.md": ["docker restart entangled", "sudo systemctl restart entangled"],
        "docs/operations.md": ["docker restart entangled"],
    }

    def test_documented_init_is_followed_by_a_restart(self):
        for document, expected in self.EXPECTED.items():
            lines = (ROOT / document).read_text().splitlines()
            found = []
            for line, following in zip(lines, lines[1:]):
                for init, restart in self.SERVICES:
                    if re.match(init, line):
                        found.append(restart)
                        with self.subTest(document=document, line=line):
                            self.assertEqual(following.split("#")[0].strip(), restart)
            self.assertEqual(found, expected, document)


if __name__ == "__main__":
    unittest.main()
