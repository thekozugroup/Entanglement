#!/usr/bin/env python3
"""Check the native archive and the GNU/Linux release baseline before signing."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from native_release_layout import RELEASE_TARGETS, is_elf_executable, verify_archive_layout


GLIBC_CEILING = (2, 35)
# Bound the temporary file used to inspect one signed executable at a time.
MAX_ELF_BYTES = 256 * 1024 * 1024


def required_glibc(report):
    """Read GNU readelf's version requirements; definitions do not describe imports."""
    needs = False
    versions = []
    for line in report.splitlines():
        # DT_RELRSZ, DT_RELR, DT_RELRENT require a loader newer than Jammy's.
        if re.match(r"^\s*0x0*2[345]\s+\(", line):
            raise ValueError("DT_RELR relocations require glibc newer than 2.35")
        if line and not line[0].isspace():
            needs = line.startswith("Version needs section ")
        elif needs:
            match = re.search(r"\bName:\s+(GLIBC_\S+)", line)
            if match:
                name = match[1]
                version = re.fullmatch(r"GLIBC_(\d+\.\d+(?:\.\d+)?)", name)
                if not version:
                    raise ValueError(f"unsupported glibc ABI requirement {name}")
                versions.append(tuple(map(int, version[1].split("."))))
    if not versions:
        raise ValueError("missing GNU libc version requirements")
    maximum = max(versions)
    if maximum > GLIBC_CEILING:
        text = ".".join(map(str, maximum))
        raise ValueError(f"requires GLIBC_{text}, exceeding the official GLIBC_2.35 ceiling")
    return maximum


def check_linux_executable(stream, size, machine):
    if size > MAX_ELF_BYTES:
        raise ValueError("official GNU/Linux release executable exceeds the 256 MiB inspection limit")
    with tempfile.NamedTemporaryFile() as binary:
        shutil.copyfileobj(stream, binary)
        binary.seek(0)
        if not is_elf_executable(binary, size, machine):
            return False
        # Cross-architecture inspection only. Never execute the archive member.
        result = subprocess.run(
            ["readelf", "--wide", "--dynamic", "--version-info", binary.name],
            env={**os.environ, "LC_ALL": "C"}, capture_output=True, text=True, timeout=30,
        )
        if result.returncode or result.stderr.strip():
            raise ValueError(f"cannot inspect version requirements: {result.stderr.strip()}")
        required_glibc(result.stdout)
    return True


def verify_official_archive(artifact, target):
    verify_archive_layout(artifact, target, check_elf=check_linux_executable)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=RELEASE_TARGETS)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    try:
        verify_official_archive(args.archive, args.target)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{args.archive.name}: {error}\n")
