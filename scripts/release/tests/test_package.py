import gzip
import hashlib
import os
import tarfile

from support import ReleaseTest, digest, elf, readelf

from layout import ReleaseError
from package import package

TARGET = "x86_64-unknown-linux-gnu"
STEM = f"entanglement-v1.2.3-{TARGET}"
NAME = STEM + ".tar.gz"
EPOCH = 1700000123


class Package(ReleaseTest):
    def setUp(self):
        super().setUp()
        self.readelf(readelf())

    def inputs(self, name, time, mode=0o644):
        source = self.root / name
        programs = source / "programs"
        (source / "docs").mkdir(parents=True)
        programs.mkdir()
        for path, contents in (
            (programs / "entangled", elf(rest=b"daemon")),
            (programs / "entangle", elf(rest=b"cli")),
            (source / "README.md", b"readme"),
            (source / "LICENSE", b"license"),
            (source / "docs/tutorial.md", b"tutorial"),
            (source / "docs/architecture.md", b"architecture"),
        ):
            path.write_bytes(contents)
            path.chmod(mode)
            os.utime(path, (time, time))
        return source, programs

    def package(self, inputs, output, target=TARGET):
        return package(*inputs, self.root / output, "v1.2.3", target, EPOCH)

    def test_the_archive_depends_only_on_the_contents(self):
        self.assertEqual(self.package(self.inputs("a", 1_000_000_000), "out-a"), NAME)
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        self.package(self.inputs("b", 1_600_000_000, mode=0o600), "out-b")
        for suffix in ("", ".sha256", ".b3"):
            first = (self.root / "out-a" / (NAME + suffix)).read_bytes()
            self.assertEqual(first, (self.root / "out-b" / (NAME + suffix)).read_bytes())

    def test_members_and_sidecars(self):
        self.package(self.inputs("a", 1), "out")
        archive = self.root / "out" / NAME
        self.assertEqual({p.name for p in archive.parent.iterdir()},
                         {NAME, NAME + ".sha256", NAME + ".b3"})
        with tarfile.open(archive) as tar:
            members = tar.getmembers()
            self.assertEqual(
                [(m.name, m.mode) for m in members],
                [(STEM, 0o755)] + [
                    (f"{STEM}/{name}", mode) for name, mode in (
                        ("LICENSE", 0o644), ("README.md", 0o644), ("architecture.md", 0o644),
                        ("entangle", 0o755), ("entangled", 0o755), ("tutorial.md", 0o644))])
            for m in members:
                self.assertEqual((m.uid, m.gid, m.uname, m.gname, m.mtime), (0, 0, "", "", EPOCH))
            self.assertEqual(tar.extractfile(f"{STEM}/entangled").read(), elf(rest=b"daemon"))
        data = archive.read_bytes()
        self.assertEqual((archive.parent / (NAME + ".sha256")).read_text(),
                         f"{hashlib.sha256(data).hexdigest()}  {NAME}\n")
        self.assertEqual((archive.parent / (NAME + ".b3")).read_text(), f"{digest(data)}  {NAME}\n")
        # The gzip header carries the commit's time and no file name.
        self.assertEqual((data[3], int.from_bytes(data[4:8], "little")), (0, EPOCH))
        gzip.decompress(data)

    def test_a_missing_file_is_an_error_and_leaves_nothing(self):
        for index, missing in enumerate(("LICENSE", "docs/tutorial.md", "programs/entangled")):
            inputs = self.inputs(f"missing-{index}", 1)
            (inputs[0] / missing).unlink()
            with self.assertRaises(OSError, msg=missing):
                self.package(inputs, f"out-{index}")
            output = self.root / f"out-{index}"
            self.assertEqual(list(output.iterdir()) if output.exists() else [], [])

    def test_links_are_refused(self):
        inputs = self.inputs("a", 1)
        (inputs[0] / "LICENSE").unlink()
        (inputs[0] / "LICENSE").symlink_to(inputs[0] / "README.md")
        with self.assertRaises(OSError):
            self.package(inputs, "out")

    def test_programs_for_another_system_are_refused(self):
        with self.assertRaisesRegex(ReleaseError, "is not a aarch64"):
            self.package(self.inputs("a", 1), "out", "aarch64-unknown-linux-gnu")
        self.readelf(readelf("GLIBC_2.39"))
        with self.assertRaisesRegex(ReleaseError, "needs GLIBC_2.39"):
            self.package(self.inputs("b", 1), "out")

    def test_no_b3sum_and_an_earlier_archive_are_errors(self):
        self.program("b3sum", "#!/bin/sh\nexit 1\n")
        with self.assertRaises(Exception):
            self.package(self.inputs("a", 1), "out")
        self.assertEqual(list((self.root / "out").iterdir()), [])
        (self.root / "out" / (NAME + ".b3")).write_text("x")
        with self.assertRaisesRegex(ReleaseError, "exists already"):
            self.package(self.inputs("b", 1), "out")
