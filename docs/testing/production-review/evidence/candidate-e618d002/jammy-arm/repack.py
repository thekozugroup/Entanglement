"""Repeat the official ARM archive packager into two isolated destinations."""
import argparse
import datetime
import filecmp
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "source"
PROOF = ROOT / "proof"
B3SUM = Path("/tmp/entanglement-release-check.zM5PAQ/usr/bin/b3sum")
CANDIDATE = json.loads((PROOF / "arm-archive.json").read_bytes())
ARCHIVE = Path(CANDIDATE["archive_path"])
ENV = {**os.environ, "PATH": str(B3SUM.parent) + ":" + os.environ["PATH"]}
MIN_FREE = 2 * 1024**3 + 100 * 1024**2


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def execute(command):
    result = subprocess.run(
        command, env=ENV, cwd=SOURCE, check=True, capture_output=True, text=True, timeout=120,
    )
    return result.stdout.strip()


def stamp():
    commit = execute(["git", "rev-parse", "HEAD"])
    source = execute([sys.executable, "-B", "scripts/production_score.py", "--source-id"])
    assert commit == CANDIDATE["source_commit"] and source == CANDIDATE["source_id"]
    return source


def checks(path):
    data = {
        "sha256": sha(path),
        "blake3": execute([str(B3SUM), "--no-names", str(path)]),
    }
    for ext, kind in (("sha256", "sha256"), ("b3", "blake3")):
        expected = f"{data[kind]}  {path.name}\n"
        assert path.with_name(f"{path.name}.{ext}").read_text() == expected
    return data


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--minimum-free-bytes", type=int, default=MIN_FREE)
args = parser.parse_args()
assert args.minimum_free_bytes >= 1024**3 + 100 * 1024**2
before = stamp()
original_checks = checks(ARCHIVE)
assert original_checks == {key: CANDIDATE[key] for key in original_checks}
repetitions = []
for _ in (1, 2):
    overlay_free = shutil.disk_usage(ROOT).free
    assert overlay_free >= args.minimum_free_bytes, (overlay_free, args.minimum_free_bytes)
    with tempfile.TemporaryDirectory(prefix="entangle-e618-arm-repack-") as temp:
        temp = Path(temp)
        command = list(CANDIDATE["command"])
        command[command.index("--output-dir") + 1] = str(temp)
        log = execute(command)
        copy = temp / ARCHIVE.name
        observed = checks(copy)
        assert observed == original_checks and filecmp.cmp(ARCHIVE, copy, shallow=False)
        gate = [*CANDIDATE["official_verification_command"][:-1], str(copy)]
        gate_output = execute(gate)
        repetitions.append({
            **observed, "bytes": copy.stat().st_size, "byte_identical": True,
            "packaging_command": command, "packager_output": log, "overlay_free_before_bytes": overlay_free,
            "official_verification_command": gate, "official_verification_exit_code": 0,
            "official_verification_stdout": gate_output,
        })
assert checks(ARCHIVE) == original_checks
receipt = {
    "source_commit": CANDIDATE["source_commit"], "source_before": before,
    "source_after": stamp(), "archive": str(ARCHIVE), "original": original_checks,
    "archive_receipt_sha256": sha(PROOF / "arm-archive.json"),
    "script_sha256": sha(Path(__file__)), "repetitions": repetitions,
    "original_minimum_free_bytes": MIN_FREE, "applied_minimum_free_bytes": args.minimum_free_bytes,
    "finished_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
}
with (PROOF / "repack-idempotence.json").open("x") as output:
    json.dump(receipt, output, indent=2)
    output.write("\n")
print("Two repeated ARM archives match the original byte for byte and pass the official gate.")
