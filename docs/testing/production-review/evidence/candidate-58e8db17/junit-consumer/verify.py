"""Read real signed-suite results using the pinned upstream junitparser wheel."""
import argparse
import collections
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    args = parser.parse_args()
    wheel = args.wheel.resolve(strict=True)
    assert digest(wheel) == "553535b8cd1672a9c8bd2c7326ae1ae69279267fbc562106b5aa44d3c5f769af"
    here = Path(__file__).resolve().parent
    candidate = here.parent
    root = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
    scorer = root / "scripts/production_score.py"
    source = subprocess.check_output([sys.executable, scorer, "--source-id"], text=True).strip()
    controlled = candidate / "distributed-rust-release.json"
    receipt = json.loads(controlled.read_bytes())
    assert source == receipt["source_before"] == receipt["source_after"]
    upstream = candidate / "distributed-rust-workspace"
    multi = upstream / "multi-suite.json.gz"
    xml = upstream / "multi-suite.xml.gz"
    verifier = candidate.parent / "candidate-296b427a/junit/verify.py"
    converter = root / "scripts/rust-test-junit.py"
    with tempfile.TemporaryDirectory() as tmp:
        temp = Path(tmp)
        multi_json = temp / "multi-suite.json"
        multi_json.write_bytes(gzip.decompress(multi.read_bytes()))
        checked = temp / "checked.json"
        subprocess.run(
            [sys.executable, verifier, "--script", converter, "--result", checked, controlled, multi_json],
            env={**os.environ, "PYTHONPATH": str(wheel), "PYTHONNOUSERSITE": "1"},
            check=True,
        )
        comparisons = json.loads(checked.read_bytes())
    assert comparisons["version"] == "5.0.3"
    upstream_comparison, = comparisons["inputs"][1]["results"]
    assert upstream_comparison["xml_sha256"] == hashlib.sha256(gzip.decompress(xml.read_bytes())).hexdigest()
    statuses = collections.Counter()
    for item in comparisons["inputs"]:
        for checked_report in item["results"]:
            statuses.update(checked_report["counts"])
    assert subprocess.check_output([sys.executable, scorer, "--source-id"], text=True).strip() == source
    inputs = (controlled, multi, xml, verifier, converter, here / "protocol.md")
    evidence = {
        "source_commit": receipt["source_commit"],
        "source_before": source,
        "source_after": source,
        "verified_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "wheel_sha256": digest(wheel),
        "inputs_sha256": {str(p.relative_to(root)): digest(p) for p in inputs},
        "upstream_emitted_xml_byte_equal": True,
        "total_statuses": dict(statuses),
        "verification": comparisons,
        "exit_code": 0,
    }
    with (here / "result.json").open("x") as result:
        json.dump(evidence, result, indent=2)
        result.write("\n")
    print(dict(statuses))


if __name__ == "__main__":
    main()
