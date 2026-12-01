"""Compare two clean, path-identical builds by the published Python component compiler."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

where = Path(__file__).resolve().parent
protocol = json.loads((where / "protocol.json").read_bytes())
comparison = json.loads((where.parent / "result.json").read_bytes())
checkout = Path.cwd()
scratch = Path(sys.argv[1])
scratch.mkdir(exist_ok=True)
assert not any(scratch.iterdir())
assert subprocess.check_output(["python3", "scripts/production_score.py", "--source-id"], text=True).strip() == protocol["source_id"]

def digest(data):
    return hashlib.sha256(data).hexdigest()

def uleb(data, offset):
    value = 0
    shift = 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, offset
        shift += 7

def sections(data):
    assert data[:4] == b"\0asm"
    rows = []
    pos = 8
    while pos < len(data):
        tag = data[pos]
        size, start = uleb(data, pos + 1)
        end = start + size
        assert end <= len(data)
        rows.append((tag, data[start:end]))
        pos = end
    return rows

compiler = sys.argv[2]
assert digest(Path(compiler).read_bytes()) == comparison["cli_launcher_sha256"]
environment = dict(os.environ, SOURCE_DATE_EPOCH=str(protocol["source_date_epoch"]), RAYON_NUM_THREADS="1", PYTHONDONTWRITEBYTECODE="1")
inputs = scratch / "inputs"
output = scratch / "output.wasm"
command = [compiler, "-d", "crates/entangle-wit/wit", "-w", "plugin", "componentize", "-p", str(inputs), "sensor", "-o", str(output)]
trials = []
epoch = protocol["source_date_epoch"]
for leg in (1, 2):
    inputs.mkdir(mode=0o700)
    for name, expected in comparison["source_files_sha256"].items():
        data = (where.parents[1] / name).read_bytes()
        assert digest(data) == expected
        path = inputs / name
        path.write_bytes(data)
        path.chmod(0o600)
        os.utime(path, (epoch, epoch))
    os.utime(inputs, (epoch, epoch))
    start = datetime.now(timezone.utc).isoformat()
    process = subprocess.run(command, cwd=checkout, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    (where / f"build-{leg}.log").write_bytes(process.stdout)
    trial = dict(leg=leg, started_utc=start, finished_utc=datetime.now(timezone.utc).isoformat(), exit_code=process.returncode, log_sha256=digest(process.stdout))
    trials.append(trial)
    inputs.rename(scratch / f"inputs-{leg}")
    if output.exists():
        data = output.read_bytes()
        trial.update(size=len(data), sha256=digest(data))
        output.rename(scratch / f"output-{leg}.wasm")
    if process.returncode:
        break

result = dict(source_id=protocol["source_id"], command=command, preregistration_sha256=digest((where / "protocol.json").read_bytes()), compiler_wheel_sha256=comparison["compiler_wheel_sha256"], trials=trials)
if len(trials) == 2 and all(t["exit_code"] == 0 for t in trials):
    originals = [(scratch / f"output-{leg}.wasm").read_bytes() for leg in (1, 2)]
    first, second = (sections(raw) for raw in originals)
    result.update(identical=originals[0] == originals[1], top_level_section_counts=[len(first),len(second)])
    if [t for t,_ in first] == [t for t,_ in second]:
        differences = []
        for index, ((tag, left), (_, right)) in enumerate(zip(first, second)):
            if left == right:
                continue
            d = dict(index=index, section_id=tag, left_size=len(left), right_size=len(right), left_sha256=digest(left), right_sha256=digest(right))
            if tag == 1 and left.startswith(b"\0asm") and right.startswith(b"\0asm"):
                a, b = sections(left), sections(right)
                if [t for t,_ in a] == [t for t,_ in b]:
                    d["differing_core_sections"] = [dict(index=i, section_id=t) for i,((t,x),(_,y)) in enumerate(zip(a,b)) if x != y]
            differences.append(d)
        result["differing_component_sections"] = differences
assert subprocess.check_output(["python3", "scripts/production_score.py", "--source-id"], text=True).strip() == protocol["source_id"]
(where / "outcome.json").write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps(result.get("differing_component_sections"), separators=(",",":")))
sys.exit(int(any(t["exit_code"] for t in trials)))
