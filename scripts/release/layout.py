"""What a release consists of: tags, targets, archive members and asset names.

Needs only the standard library and runs on Python 3.9 and later: the
ubuntu-22.04 runners that build the Linux archives have Python 3.10.
"""

import os
from pathlib import Path
import re
import struct
import subprocess

# The shape scripts/install.sh and `entangle release verify` accept.
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?")
# What plan.py appends to the crate version for a build that is not a release.
DEV_SUFFIX = re.compile(r"[-.]dev\.[0-9a-f]{12}$")

# target -> (executable format, machine or CPU number)
TARGETS = {
    "x86_64-unknown-linux-gnu": ("ELF", 62),
    "aarch64-unknown-linux-gnu": ("ELF", 183),
    "aarch64-apple-darwin": ("Mach-O", 0x0100000C),
    "x86_64-apple-darwin": ("Mach-O", 0x01000007),
}

BINARIES = ("entangle", "entangled")
DOCUMENTS = ("LICENSE", "README.md", "docs/architecture.md", "docs/tutorial.md")
DIRECTORY_MODE = 0o755
# Member name in the archive -> mode.
MEMBERS = {
    **{Path(document).name: 0o644 for document in DOCUMENTS},
    **{binary: 0o755 for binary in BINARIES},
}

# Written by the tag run, and by the holders of the release key.
CI_SIDECARS = (".sha256", ".b3", ".sigstore")
KEY_SIDECAR = ".ed25519"

# Ubuntu 22.04, which the Linux archives are built on and must start on.
GLIBC_CEILING = (2, 35)
# The libraries of glibc and the GCC runtime. Anything else would have to be
# installed on the user's machine first.
SYSTEM_LIBRARIES = re.compile(
    r"(libc|libm|libdl|libpthread|librt|libutil|libresolv|libgcc_s|ld-linux-(x86-64|aarch64))\.so\.[0-9]+"
)


class ReleaseError(Exception):
    """The release must not go on; the message says why."""


def check_tag(tag):
    if not TAG.fullmatch(tag):
        raise ReleaseError(f"{tag!r} is not a release tag (vX.Y.Z or vX.Y.Z-rc.1)")
    return tag


def program_version(version):
    """The version the programs in the archive for `version` must report."""
    return DEV_SUFFIX.sub("", check_tag(version)[1:])


def archive_stem(version, target):
    if target not in TARGETS:
        raise ReleaseError(f"{target!r} is not a release target")
    return f"entanglement-{check_tag(version)}-{target}"


def archive_names(version):
    return [archive_stem(version, target) + ".tar.gz" for target in TARGETS]


def asset_names(version):
    """Every file of a release that is ready to publish."""
    return {
        archive + suffix
        for archive in archive_names(version)
        for suffix in ("", *CI_SIDECARS, KEY_SIDECAR)
    }


def check_glibc(readelf_output):
    """Check what `readelf --dynamic --version-info` says a program needs."""
    needs = False
    versions = []
    for line in readelf_output.splitlines():
        # DT_RELRSZ, DT_RELR and DT_RELRENT: only the loader of glibc 2.36 and
        # later applies these relocations.
        if re.match(r"\s*0x0*2[345]\s+\(", line):
            raise ReleaseError("uses DT_RELR relocations, which need glibc 2.36")
        library = re.search(r"\(NEEDED\).*\[(.+)\]", line)
        if library and not SYSTEM_LIBRARIES.fullmatch(library[1]):
            raise ReleaseError(f"needs the library {library[1]}, which is not part of glibc or the GCC runtime")
        if line and not line[0].isspace():
            needs = line.startswith("Version needs section")
        elif needs:
            name = re.search(r"\bName:\s+(GLIBC_\S+)", line)
            if name:
                number = re.fullmatch(r"GLIBC_([0-9]+(?:\.[0-9]+)+)", name[1])
                if not number:
                    raise ReleaseError(f"needs the glibc interface {name[1]}")
                versions.append(tuple(int(part) for part in number[1].split(".")))
    if not versions:
        raise ReleaseError("readelf shows no glibc version requirement")
    newest = max(versions)
    if newest > GLIBC_CEILING:
        text, ceiling = (".".join(map(str, v)) for v in (newest, GLIBC_CEILING))
        raise ReleaseError(f"needs GLIBC_{text}, but releases must start on glibc {ceiling}")
    return newest


def check_program(path, target):
    """Check the format, the CPU and, on Linux, what the program needs to start."""
    path = Path(path)
    format_name, machine = TARGETS[target]
    with path.open("rb") as program:
        header = program.read(20)
    if format_name == "ELF":
        found = header[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<H", header, 18)[0]
    else:
        found = header[:4] == b"\xcf\xfa\xed\xfe" and struct.unpack_from("<I", header, 4)[0]
    if found != machine:
        raise ReleaseError(f"{path.name} is not a {target} program")
    if format_name == "ELF":
        report = subprocess.run(
            ["readelf", "--wide", "--dynamic", "--version-info", str(path)],
            env={**os.environ, "LC_ALL": "C"},
            capture_output=True,
            text=True,
        )
        if report.returncode or report.stderr.strip():
            raise ReleaseError(f"readelf cannot read {path.name}: {report.stderr.strip()}")
        try:
            check_glibc(report.stdout)
        except ReleaseError as error:
            raise ReleaseError(f"{path.name} {error}") from None


def main(run):
    """Run a command's `run` and turn an expected failure into an error line."""
    try:
        run()
    except (ReleaseError, OSError, subprocess.SubprocessError) as error:
        prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
        raise SystemExit(prefix + str(error).replace("\n", " ")) from None
