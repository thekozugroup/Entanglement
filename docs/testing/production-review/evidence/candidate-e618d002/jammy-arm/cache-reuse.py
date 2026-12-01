"""Summarize every Cargo compiler artifact and assert fresh workspace output."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

log, result, source = map(Path, sys.argv[1:])
lines = log.read_text().splitlines()
messages = [json.loads(line) for line in lines if line.startswith("{") and line.endswith("}")]
assert [m.get("success") for m in messages if m.get("reason") == "build-finished"] == [True]
artifacts = [m for m in messages if m.get("reason") == "compiler-artifact"]
rows = []
for m in artifacts:
    local = m["package_id"].startswith("path+file:///inputs/58e8db17-arm/source/")
    package = m["package_id"]
    assert local or package.startswith("registry+"), package
    assert not (local and m["fresh"]), package
    rows.append(dict(package=package, target=m["target"]["name"], kind=m["target"]["kind"],
                     workspace=local, reused=m["fresh"], executable=m["executable"]))
required = {"entangle", "entangled", "cargo-entangle", "xtask"}
assert {r["target"] for r in rows if r["workspace"] and not r["reused"] and r["executable"]} >= required
counts = Counter(("workspace" if r["workspace"] else "registry", "reused" if r["reused"] else "built") for r in rows)
record = dict(
    compile_log_sha256=hashlib.sha256(log.read_bytes()).hexdigest(),
    source_inputs_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
    compiler_artifact_counts={f"{k[0]}_{k[1]}":v for k,v in counts.items()},
    workspace_binaries_rebuilt=sorted(required), cargo_compiler_artifacts=rows,
)
with result.open("x") as out:
    json.dump(record, out, indent=2)
    out.write("\n")
