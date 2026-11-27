#!/usr/bin/env python3
"""Conformance checks for the official GNU/Linux archive compatibility gate."""

import io
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
from native_release_layout import DIRECTORY_MODE, RELEASE_FILES, verify_archive_layout
from official_native_release import required_glibc, verify_official_archive


class GlibcRequirements(unittest.TestCase):
    def test_numeric_versions_from_all_needed_libraries(self):
        needs = "Version needs section '.gnu.version_r' contains 2 entries:\n"
        needs += " 0x0010: Version: 1  File: libc.so.6  Cnt: 2\n"
        needs += " 0x0020: Name: GLIBC_2.9  Flags: none  Version: 3\n"
        needs += " 0x0030: Name: GLIBC_2.2.5  Flags: none  Version: 4\n"
        needs += " 0x0040: Version: 1  File: libm.so.6  Cnt: 1\n"
        needs += " 0x0050: Name: GLIBC_2.35  Flags: none  Version: 5\n"
        self.assertEqual(required_glibc(needs), (2, 35))
        with self.assertRaisesRegex(ValueError, "GLIBC_2.36"):
            required_glibc(needs.replace("GLIBC_2.35", "GLIBC_2.36"))

    def test_missing_opaque_and_packed_relocation_requirements_fail(self):
        definitions = "Version definition section '.gnu.version_d':\n 0x0000: Name: GLIBC_2.35\n"
        needs = "Version needs section '.gnu.version_r':\n 0x0010: Name: GLIBC_2.34\n"
        with self.assertRaisesRegex(ValueError, "missing"):
            required_glibc(definitions)
        for label in ("GLIBC_PRIVATE", "GLIBC_ABI_DT_RELR"):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, label):
                required_glibc(needs + " 0x0020: Name: " + label)
        for tag in ("0x23 (RELRSZ)", "0x24 (RELR)", "0x25 (RELRENT)"):
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "DT_RELR"):
                required_glibc(" " + tag + " 8 (bytes)\n" + needs)


@unittest.skipUnless(sys.platform == "linux" and shutil.which("cc") and shutil.which("readelf")
                     and platform.machine() in ("x86_64", "aarch64"), "requires native Linux GNU build tools")
class ArchivedELFs(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        self.target = platform.machine() + "-unknown-linux-gnu"
        self.base = "entanglement-v1.0.0-" + self.target

    def fixture(self, version):
        # Link, but never run, a tiny fixture with the specified imported symbol version.
        lib = self.work / 'libfixture.so'
        version_script = self.work / 'versions'
        version_script.write_text(f"GLIBC_{version} {{ global: fixture; }};")
        subprocess.run(['cc', '-x', 'c', '-', '-o', lib, '-fPIC', '-shared', '-nostdlib',
                        f'-Wl,--version-script={version_script}'], input=b'int fixture(void) { return 1; }', check=True)
        binary = self.work / 'main'
        subprocess.run(['cc', '-x', 'c', '-', '-o', binary, '-nostdlib', '-Wl,-e,entry', '-L', self.work, '-lfixture'],
                       input=b'extern int fixture(void); int entry(void) { return fixture(); }', check=True)
        return binary.read_bytes()

    def archive(self, cli, daemon):
        path = self.work / (self.base + '.tar.gz')
        with tarfile.open(path, 'w:gz') as out:
            directory = tarfile.TarInfo(self.base)
            directory.type = tarfile.DIRTYPE
            directory.mode = DIRECTORY_MODE
            out.addfile(directory)
            for name, mode in RELEASE_FILES:
                name = Path(name).name
                data = {'entangle': cli, 'entangled': daemon}.get(name, b'documentation')
                member = tarfile.TarInfo(f'{self.base}/{name}')
                member.mode = mode
                member.size = len(data)
                out.addfile(member, io.BytesIO(data))
        return path

    def test_official_ceiling_applies_to_each_archived_executable(self):
        supported, newer = self.fixture('2.35'), self.fixture('2.39')
        verify_official_archive(self.archive(supported, supported), self.target)
        for cli, daemon, name in [(newer, supported, 'entangle'), (supported, newer, 'entangled')]:
            with self.subTest(name=name):
                artifact = self.archive(cli, daemon)
                verify_archive_layout(artifact, self.target)
                with self.assertRaisesRegex(ValueError, rf"/{name}': requires GLIBC_2.39"):
                    verify_official_archive(artifact, self.target)


if __name__ == "__main__":
    unittest.main()
