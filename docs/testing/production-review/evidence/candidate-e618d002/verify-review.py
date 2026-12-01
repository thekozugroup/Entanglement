"""Reproduce the integrated scorecards and check local copies of the reviewed archives."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[4]
SOURCE = "sha256:7f3b694d9292a7d47e4ee5f1e3c34356b225ea7019540a8dc0230cc53d4a8317"
SOURCE_COMMIT = "e618d002f4c9b2cea6ee64d98bd475f14dc23e32"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, action="append", default=[],
                        help="check an unsigned candidate tar.gz against its archive receipt (repeatable)")
    args = parser.parse_args()
    scorer = [sys.executable, str(ROOT / "scripts/production_score.py")]
    state = subprocess.check_output([*scorer, "--source-id"], cwd=ROOT, text=True).strip()
    if state != SOURCE:
        verifier = (HERE / "verify-review.py").relative_to(ROOT)
        commit = subprocess.check_output(
            ["git", "log", "-1", "--format=%H", "--diff-filter=A", "--", str(verifier)],
            cwd=ROOT,
            text=True,
        ).strip()
        sys.exit(
            "The working tree differs from the measured source. "
            f"Check out qualification commit {commit or '<qualification-commit>'} in a separate clone "
            "and run the verifier there."
        )
    inventory = json.loads((HERE / "artifact-inventory.json").read_bytes())
    if inventory["source_commit"] != SOURCE_COMMIT or inventory["source_id"] != state:
        sys.exit("Release inventory identifies another source.")
    for name, digest in inventory["files_sha256"].items():
        artifact = (HERE / name).resolve(strict=True)
        if not artifact.is_relative_to(HERE) or hashlib.sha256(artifact.read_bytes()).hexdigest() != digest:
            sys.exit(f"Release evidence digest differs: {name}")
    print(f"verified {len(inventory['files_sha256'])} release evidence files")
    prior = HERE.parent / "candidate-58e8db17" / "artifact-inventory.json"
    if hashlib.sha256(prior.read_bytes()).hexdigest() != inventory["prior_qualification_inventory_sha256"]:
        sys.exit("The preceding 58e8db17 qualification inventory differs.")
    signing = HERE / "independent-transition" / "check-public-challenges.py"
    subprocess.run([sys.executable, str(signing), "--digests-only"], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    print("verified all signed challenge inputs from both release assessments")
    approval = json.loads((HERE / "qa-rubric-adjudication.json").read_bytes())
    if approval["source_commit"] != SOURCE_COMMIT or approval["reviewer"] != "independent QA (/root/independent_qa)":
        sys.exit("Independent reviewer or revision differs.")
    review = (HERE / "qa-rubric-adjudication.md").read_bytes()
    if approval["source_before"] != state or approval["source_after"] != state or hashlib.sha256(review).hexdigest() != approval["report_sha256"]:
        sys.exit("Independent review source or content digest differs.")
    reviewed = {}
    bindings = {
        "literal-draft.json": approval["reviewed_literal_sha256"],
        "conservative-draft.json": approval["reviewed_conservative_sha256"],
        "normalized-receipt-index.json": approval["normalized_receipt_index_sha256"],
        **approval["approved_score_outputs"],
    }
    for name, digest in bindings.items():
        raw = gzip.decompress((HERE / "score-review-inputs" / (name + ".gz")).read_bytes())
        if hashlib.sha256(raw).hexdigest() != digest:
            sys.exit(f"Independent review input differs: {name}")
        reviewed[name] = json.loads(raw)
    index = reviewed["normalized-receipt-index.json"]
    for lane in ("final", "conservative"):
        ledger_path = HERE.parents[1] / "runs" / f"candidate-e618d002-{lane}.json"
        ledger = json.loads(ledger_path.read_bytes())
        variant = "literal" if lane == "final" else lane
        adjudicated = reviewed[f"{variant}-draft.json"]["observations"]
        if ledger["observations"].keys() != adjudicated.keys():
            sys.exit(f"Independently reviewed {variant} gates differ.")
        for gate, record in adjudicated.items():
            actual = ledger["observations"][gate]
            if any(actual[k] != record[k] for k in ("status", "reason")):
                sys.exit(f"Independently reviewed disposition differs: {gate}")
            if actual["status"] == "pass" and (actual["reviewed_at_utc"] != approval["reviewed_utc"] or actual["reviewer"] != approval["reviewer"]):
                sys.exit(f"Independent reviewer or time differs: {gate}")
            expected = []
            for original in record.get("evidence", []):
                item = original.copy()
                key = item.pop("draft_normalized_receipt_key", None)
                if key is not None:
                    item["receipt_path"] = index[key]["proposed_workspace_path"]
                    digest = hashlib.sha256((ROOT / item["receipt_path"]).read_bytes()).hexdigest()
                    if digest != index[key]["sha256"]:
                        sys.exit(f"Reviewed normalized receipt differs: {gate}")
                expected.append(item)
            if expected != actual.get("evidence", []):
                sys.exit(f"Reviewed evidence references differ: {gate}")
        references = [ref for obs in ledger["observations"].values() for ref in obs.get("evidence", [])]
        for ref in references:
            for field in ("path", "receipt_path"):
                if not (ROOT / ref[field]).resolve().is_relative_to(HERE):
                    sys.exit(f"Evidence belongs to another review: {ref[field]}")
        scored = subprocess.run([*scorer, "--run", str(ledger_path)], cwd=ROOT, capture_output=True)
        if scored.returncode != 1 or json.loads(scored.stdout) != json.loads((HERE / f"{lane}-score.json").read_bytes()):
            sys.exit(f"Could not reproduce {lane} score. {scored.stderr.decode().strip()}")
        if json.loads(scored.stdout) != reviewed[f"{variant}-score.json"]:
            sys.exit(f"Scorer differs from the output approved by QA for {variant}.")
        print(f"{lane}: verified {len(ledger['observations'])} checks and {len(references)} execution references")
    supplement = json.loads((HERE / "qa-supplement.json").read_bytes())
    if supplement["source_id"] != SOURCE or supplement["source_commit"] != SOURCE_COMMIT:
        sys.exit("Independent supplemental review refers to another candidate.")
    checked = dict(supplement["evidence_sha256"])
    checked[supplement["report"]] = supplement["report_sha256"]
    for name, digest in checked.items():
        target = (HERE / name).resolve(strict=True)
        if not target.is_relative_to(HERE) or hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            sys.exit(f"Supplemental review digest differs: {name}")
    print(f"verified supplemental review of {len(supplement['evidence_sha256'])} evidence files")
    if args.archive:
        sys.path.insert(0, str(ROOT / "scripts"))
        from native_release_layout import verify_archive_layout
        from official_native_release import verify_official_archive
        native = json.loads((HERE / "native-archives.json").read_bytes())
        if native["source_commit"] != SOURCE_COMMIT or native["source_id"] != SOURCE:
            sys.exit("The archive manifest identifies another source.")
        for path in args.archive:
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            record = native["archives"].get(digest)
            if record is None or path.name != record["filename"]:
                sys.exit(f"Unrecognized local archive: {path}")
            verify_archive_layout(path, record["target"])
            if record["meets_glibc_ceiling"]:
                verify_official_archive(path, record["target"])
            else:
                try:
                    verify_official_archive(path, record["target"])
                except ValueError as error:
                    if "GLIBC_2.39" not in str(error):
                        raise
                else:
                    sys.exit("The local Debian development archive unexpectedly passed the release policy.")
            print(f"verified {record['label']} SHA-256 {digest}")


if __name__ == "__main__":
    main()
