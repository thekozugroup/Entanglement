"""Verify and inventory the three local native archives for the frozen source."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

EVIDENCE = Path(__file__).resolve().parent
ROOT = EVIDENCE.parents[4]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
from native_release_layout import verify_archive_layout

COMMIT = "e618d002f4c9b2cea6ee64d98bd475f14dc23e32"
SOURCE = "sha256:7f3b694d9292a7d47e4ee5f1e3c34356b225ea7019540a8dc0230cc53d4a8317"
B3SUM = "/tmp/entanglement-release-check.zM5PAQ/usr/bin/b3sum"
TARGETS = (
    ("", "x86_64-unknown-linux-gnu", "linux-archive.json",
     "Debian 13 host development x86_64", False),
    ("-ubuntu22-x86", "x86_64-unknown-linux-gnu", "jammy-x86/jammy-linux-archive.json",
     "Ubuntu 22.04 native x86_64", True),
    ("-ubuntu22-aarch64", "aarch64-unknown-linux-gnu", "jammy-arm/arm-archive.json",
     "Ubuntu 22.04 cross-compiled AArch64", True),
)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def command(args):
    return subprocess.check_output(args, cwd=ROOT, text=True, timeout=60).strip()


def stamp():
    commit = command(["git", "rev-parse", "HEAD"])
    source = command([sys.executable, "-B", SCRIPTS / "production_score.py", "--source-id"])
    assert (commit, source) == (COMMIT, SOURCE)
    return source


def inspect_elf(archive, names, target):
    expect_machine, expect_loader = {
        "x86_64-unknown-linux-gnu": ("Advanced Micro Devices X86-64", "/lib64/ld-linux-x86-64.so.2"),
        "aarch64-unknown-linux-gnu": ("AArch64", "/lib/ld-linux-aarch64.so.1"),
    }[target]
    parent = archive.name.removesuffix(".tar.gz")
    result = {}
    with tarfile.open(archive) as content:
        for name, digest in names.items():
            with tempfile.NamedTemporaryFile() as payload, content.extractfile(f"{parent}/{name}") as entry:
                shutil.copyfileobj(entry, payload)
                payload.flush()
                assert sha(Path(payload.name)) == digest
                report = command(["readelf", "--wide", "--file-header", "--program-headers",
                                  "--dynamic", "--version-info", payload.name])
            machine = re.search(r"^\s*Machine:\s*(\S.*)$", report, re.M)[1]
            loader = re.search(r"Requesting program interpreter: (\S+?)\]", report)[1]
            assert (machine, loader) == (expect_machine, expect_loader)
            needs = report.split("Version needs section", 1)[1]
            versions = re.findall(r"Name: GLIBC_(\d+(?:\.\d+)+)\b", needs)
            maximum = max(versions, key=lambda x:tuple(map(int, x.split("."))))
            result[name] = dict(sha256=digest, machine=machine, interpreter=loader,
                                highest_required_glibc=maximum)
    return result


def verify_entry(suffix, target, path, label, expected_pass):
    receipt_path = EVIDENCE / path
    receipt = json.loads(receipt_path.read_bytes())
    assert receipt["source_commit"] == COMMIT
    assert receipt["source_before"] == receipt["source_id"] == receipt["source_after"] == SOURCE
    archive = ROOT / "target/release-candidate" / (COMMIT[:12] + suffix) / receipt["name"]
    assert archive.name == f"entanglement-v0.1.0-{target}.tar.gz"
    assert archive.stat().st_size == receipt["size"]
    digest = sha(archive)
    blake3 = command([B3SUM, "--no-names", archive])
    assert (digest, blake3) == (receipt["sha256"], receipt["blake3"])
    sidecars = {}
    for ext, expected in ((".sha256", digest), (".b3", blake3)):
        sidecar = archive.with_name(archive.name + ext)
        assert sidecar.read_text() == f"{expected}  {archive.name}\n"
        sidecars[ext] = sha(sidecar)
    verify_archive_layout(archive, target)
    abi = subprocess.run([sys.executable, "-B", SCRIPTS / "official_native_release.py", target, archive],
                         cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert (abi.returncode == 0) == expected_pass
    if not expected_pass:
        assert "GLIBC_2.39" in abi.stderr and "exceeding the official GLIBC_2.35 ceiling" in abi.stderr
    names = {name: receipt["files_sha256"][name] for name in ("entangle", "entangled")}
    elf = inspect_elf(archive, names, target)
    result = dict(filename=archive.name, archive_path=str(archive.relative_to(ROOT)),
                  target=target, label=label, meets_glibc_ceiling=expected_pass,
                  receipt=path, receipt_sha256=sha(receipt_path), blake3=blake3,
                  sidecars_sha256=sidecars, size=archive.stat().st_size,
                  generic_layout="passed", official_gate="passed" if expected_pass else "rejected",
                  diagnostic=abi.stderr.strip() or None, elf=elf)
    return digest, result


def main():
    before = stamp()
    archives = dict(verify_entry(*entry) for entry in TARGETS)
    assert len(archives) == len(TARGETS)
    after = stamp()
    output = dict(source_commit=COMMIT, source_id=SOURCE, source_before=before,
                  source_after=after, archives=archives)
    with (EVIDENCE / "native-archives.json").open("x") as file:
        json.dump(output, file, indent=2)
        file.write("\n")
    print("Verified the three archive receipts, both checksums, both ELF payloads and GNU ABI results.")


if __name__ == "__main__":
    main()
