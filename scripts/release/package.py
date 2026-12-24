#!/usr/bin/env python3
"""Pack the release programs and documents of one target.

The archive depends only on the input files, the version and --epoch: members
have a fixed order, mode and owner, and carry the epoch as their time. (The
compressed bytes also depend on the zlib of the Python that runs this.) Prints
the archive's name.
"""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile

from layout import BINARIES, DIRECTORY_MODE, DOCUMENTS, MEMBERS, ReleaseError
from layout import archive_stem, check_program, main


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as file:
        for block in iter(lambda: file.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def blake3(path):
    digest = subprocess.run(
        ["b3sum", "--no-names", str(path)], capture_output=True, text=True, check=True
    ).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ReleaseError(f"b3sum printed {digest!r}, not a digest")
    return digest


def member(name, mode, epoch):
    info = tarfile.TarInfo(name)
    info.mode = mode
    info.mtime = epoch
    return info


def pack(archive, stem, inputs, epoch):
    with archive.open("wb") as raw, gzip.GzipFile(
        filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=epoch
    ) as compressed, tarfile.open(
        fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT
    ) as tar:
        directory = member(stem, DIRECTORY_MODE, epoch)
        directory.type = tarfile.DIRTYPE
        tar.addfile(directory)
        for path in sorted(inputs, key=lambda p: p.name):
            # A link would put a file into the release that is not the one checked.
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as file:
                status = os.fstat(file.fileno())
                if not stat.S_ISREG(status.st_mode):
                    raise ReleaseError(f"{path} is not a regular file")
                info = member(f"{stem}/{path.name}", MEMBERS[path.name], epoch)
                info.size = status.st_size
                tar.addfile(info, file)


def package(source, programs, output, version, target, epoch):
    stem = archive_stem(version, target)
    name = stem + ".tar.gz"
    outputs = [name, name + ".sha256", name + ".b3"]
    for existing in outputs:
        if (output / existing).exists():
            raise ReleaseError(f"{output / existing} exists already")
    for binary in BINARIES:
        check_program(programs / binary, target)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".package-", dir=output) as scratch:
        scratch = Path(scratch)
        inputs = [source / d for d in DOCUMENTS] + [programs / b for b in BINARIES]
        pack(scratch / name, stem, inputs, epoch)
        for suffix, digest in ((".sha256", sha256), (".b3", blake3)):
            line = f"{digest(scratch / name)}  {name}\n"
            (scratch / (name + suffix)).write_bytes(line.encode("ascii"))
        for finished in outputs:
            (scratch / finished).rename(output / finished)
    return name


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--programs", required=True, type=Path, help="directory of the binaries")
    parser.add_argument("--epoch", required=True, type=int, help="time of the released commit")
    parser.add_argument("--output", type=Path, default=Path("."))
    options = parser.parse_args()
    if not 0 <= options.epoch < 1 << 32:
        raise ReleaseError("--epoch does not fit the time field of gzip")
    source = Path(__file__).resolve().parents[2]
    print(package(source, options.programs, options.output, options.version, options.target,
                  options.epoch))


if __name__ == "__main__":
    main(run)
