"""Shared fixtures: stand-ins for the programs that the release scripts call."""

import hashlib
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

# From `readelf --wide --dynamic --version-info`, shortened.
READELF = """
Dynamic section at offset 0x1f8 contains 30 entries:
  Tag        Type                         Name/Value
 0x0000000000000001 (NEEDED)             Shared library: [libgcc_s.so.1]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
{dynamic}
Version symbols section '.gnu.version' contains 3 entries:
 Addr: 0x0000000000000cd2  Offset: 0x00000cd2  Link: 7 (.dynsym)
  000:   0 (*local*)       2 (GLIBC_9.9)     3 (GCC_3.0)

Version needs section '.gnu.version_r' contains 2 entries:
 Addr: 0x0000000000000d30  Offset: 0x00000d30  Link: 8 (.dynstr)
  000000: Version: 1  File: libgcc_s.so.1  Cnt: 1
  0x0010:   Name: GCC_3.0  Flags: none  Version: 3
  0x0020: Version: 1  File: libc.so.6  Cnt: 2
  0x0030:   Name: GLIBC_2.4  Flags: none  Version: 4
  0x0040:   Name: {newest}  Flags: none  Version: 2
"""


def readelf(newest="GLIBC_2.35", dynamic=""):
    return READELF.format(newest=newest, dynamic=dynamic)


def elf(machine=62, rest=b""):
    return b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HH", 3, machine) + rest


def mach_o(cpu=0x0100000C, rest=b""):
    return struct.pack("<II", 0xFEEDFACF, cpu) + b"\0" * 24 + rest


def digest(data):
    """What the `b3sum` stand-in prints for `data`: a keyed SHA-256."""
    return hashlib.sha256(b"b3" + data).hexdigest()


B3SUM = f"""#!{sys.executable}
import hashlib, sys
print(hashlib.sha256(b"b3" + open(sys.argv[-1], "rb").read()).hexdigest())
"""


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="release-test-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.set_environment(PATH=f"{self.bin}:{os.environ['PATH']}")
        self.program("b3sum", B3SUM)

    def set_environment(self, **values):
        for name, value in values.items():
            old = os.environ.get(name)
            os.environ[name] = value
            if old is None:
                self.addCleanup(os.environ.pop, name, None)
            else:
                self.addCleanup(os.environ.__setitem__, name, old)

    def program(self, name, text):
        path = self.bin / name
        path.write_text(text)
        path.chmod(0o755)
        return path

    def readelf(self, report):
        (self.root / "readelf.txt").write_text(report)
        self.program("readelf", f"#!/bin/sh\ncat '{self.root}/readelf.txt'\n")
