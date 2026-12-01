"""One observational RAW local/mesh pair per fresh cluster in fixed A/B/B/A order."""
import argparse
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import traceback

OUT = Path(__file__).resolve().parent
PARENT = OUT.parent
ROOT = OUT.parents[5]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


raw = module("raw_primary", PARENT / "raw-batch/run.py")
perf = raw.perf
verify = module("raw_verify", ROOT / "scripts/benchmark_raw_batch.py")
qa = module("raw_readiness_fixture", ROOT / "scripts/tests/image-dehaze-batch.py")
PLAN = json.loads((OUT / "preregistration.json").read_bytes())
PRIMARY_PLAN = json.loads((PARENT / "raw-batch/preregistration.json").read_bytes())


def write(path, obj):
    with path.open("x") as out:
        json.dump(obj, out, indent=2, allow_nan=False)
        out.write("\n")


def probes(coordinator, workers, plugin):
    payload = qa.warmup_png()
    assert hashlib.sha256(payload).hexdigest() == PLAN["probe_input_sha256"]
    assert len(payload) < 256 * 1024
    rows = []
    for worker in workers:
        request = json.loads(raw.dispatch_frame(plugin, payload, [worker.peer]))
        request["params"].update(cpu_cores=0.0, memory_bytes=256 * 1024**2)
        line = json.dumps(request, separators=(",", ":")).encode() + b"\n"
        row = dict(worker=worker.peer, started_utc=perf.utc(), params=request["params"].copy())
        row["params"].pop("input")
        row.update(input_bytes=len(payload), input_sha256=PLAN["probe_input_sha256"])
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(6)
                client.connect(str(coordinator.sock))
                client.sendall(line)
                with client.makefile("rb") as inbound:
                    reply = inbound.readline(512 * 1024)
            assert reply.endswith(b"\n"), "incomplete probe RPC"
            body = json.loads(reply)
            if "error" in body:
                row.update(rpc_error=body["error"], passed=False)
            else:
                result = raw.decoded(reply)
                data = bytes(result["output"])
                digest = hashlib.sha256(data).hexdigest()
                dims = qa.decode_linear_png(data)[:2]
                row.update(chosen_peer=result["chosen_peer"], score=result["score"],
                           reason=result["reason"], dimensions=dims, output_sha256=digest,
                           passed=result["chosen_peer"] == worker.peer and dims == (32, 32)
                           and digest == PLAN["probe_output_sha256"])
        except Exception as error:
            row.update(probe_error=repr(error), passed=False)
        row["finished_utc"] = perf.utc()
        rows.append(row)
    return rows


def cli_route(record, folder, temp, binaries, sources, node, peers, plugin, route):
    output = temp / route
    args = [binaries / "entangle", "image", "dehaze", "--recursive", sources,
            "--output-dir", output, "--plugin", plugin, "--jobs", str(PLAN["jobs"]),
            "--tile-edge", str(PLAN["tile_edge_px"]), "--json"]
    for peer in sorted(peers):
        args.extend(("--allow", peer))
    receipt = dict(started_utc=perf.utc(), command=[os.fspath(x) for x in args])
    record[route] = receipt
    stdout = folder / f"{route}.stdout.ndjson"
    stderr = folder / f"{route}.stderr.log"
    with stdout.open("xb") as out, stderr.open("xb") as err:
        completed = subprocess.run(
            args, cwd=ROOT, env=verify.profile_env(node.home), stdout=out, stderr=err,
            timeout=PLAN["route_timeout_s"],
        )
    receipt.update(exit_code=completed.returncode, finished_utc=perf.utc(),
                   stdout_sha256=perf.sha(stdout), stderr_sha256=perf.sha(stderr))
    if completed.returncode:
        raise RuntimeError(f"{route} CLI exit {completed.returncode}")
    expected = PRIMARY_PLAN["expected_png_sha256"]
    try:
        digests, counts, photos = verify.verify_run(
            stdout.read_bytes(), output, PRIMARY_PLAN["input_sha256"], peers, PLAN["tile_edge_px"], expected,
        )
        receipt.update(output_sha256=digests, worker_tiles=counts, photos=photos, unused_workers=[])
    except verify.BatchVerificationError as error:
        receipt.update(error.observations)
        failed = error.observations
        if (route != "mesh" or not failed["unused_workers"] or failed["missing_sources"]
                or failed["digest_mismatches"] or failed["missing_from_reference"]
                or failed["missing_from_outputs"]):
            raise
    assert receipt["output_sha256"] == expected
    lines = [json.loads(line) for line in stdout.read_bytes().splitlines()][:-1]
    receipt["tile_ordinals_by_photo"] = {line["input"]: line["tile_workers"] for line in lines}
    assert set(receipt["worker_tiles"]) == peers
    assert sum(receipt["worker_tiles"].values()) == 18
    for photo, counts in receipt["photos"].items():
        assert sum(counts["worker_tiles"].values()) == (12 if photo.endswith(".cr2") else 6)
    receipt["all_workers_used"] = not receipt["unused_workers"]


def run_arm(label, number, input_dir):
    folder = OUT / f"arm-{number}-{label}"
    folder.mkdir()
    record = dict(release=label, number=number, started_utc=perf.utc(), error=None)
    try:
        with tempfile.TemporaryDirectory(prefix="ent-raw-abba-", dir="/tmp") as scratch, ExitStack() as stack:
            temp = Path(scratch)
            binaries = temp / "release"
            binding = PLAN["archives"][label]
            record["archive"] = perf.verify_archive(binding, binaries)
            sources = temp / "source"
            sources.mkdir()
            for name, digest in PRIMARY_PLAN["input_sha256"].items():
                shutil.copyfile(input_dir / name, sources / name)
                assert perf.sha(sources / name) == digest
            coordinator, workers, plugin = raw.prepare_cluster(temp, stack, binaries, record)
            cli_route(record, folder, temp, binaries, sources, workers[0], {workers[0].peer}, plugin, "local")
            record["profile_probes_before_mesh"] = probes(coordinator, workers, plugin)
            try:
                cli_route(record, folder, temp, binaries, sources, coordinator,
                          {worker.peer for worker in workers}, plugin, "mesh")
            finally:
                record["profile_probes_after_mesh"] = probes(coordinator, workers, plugin)
            assert perf.sha(ROOT / binding["archive"]) == binding["sha256"]
            assert perf.sha(ROOT / binding["release_receipt"]) == binding["release_receipt_sha256"]
            for name, digest in binding["files_sha256"].items():
                assert perf.sha(binaries / name) == digest
            assert raw.checked_inputs(PRIMARY_PLAN) == input_dir
    except Exception:
        record["error"] = traceback.format_exc()
    finally:
        record["finished_utc"] = perf.utc()
        write(folder / "receipt.json", record)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true", help="verify bindings without starting daemons")
    args = parser.parse_args()
    before = perf.source()
    assert before == PLAN["source"]
    for path, digest in PLAN["binding_sha256"].items():
        assert perf.sha(ROOT / path) == digest, path
    assert perf.sha(Path(__file__)) == PLAN["runner_sha256"]
    input_dir = raw.checked_inputs(PRIMARY_PLAN)
    assert PLAN["order"] == ["A", "B", "B", "A"]
    if args.preflight:
        print("Verified exact source, immutable input and archive receipts, and diagnostic bindings.")
        return 0
    os.environ.clear()
    os.environ.update(perf.ENV)
    os.environ["PATH"] = str(raw.DECODER) + os.pathsep + os.environ["PATH"]
    started = perf.utc()
    readings = []
    stop = threading.Event()
    monitor = threading.Thread(target=perf.monitor, args=(stop, readings))
    monitor.start()
    try:
        arms = [run_arm(label, i, input_dir) for i, label in enumerate(PLAN["order"], 1)]
    finally:
        stop.set()
        monitor.join()
    detected_builds = [build for sample in readings for build in sample["active_builds"]]
    after = perf.source()
    assert after == before
    write(OUT / "result.json", dict(source_before=before, source_after=after,
          started_utc=started, finished_utc=perf.utc(), order=PLAN["order"],
          plan_sha256=perf.sha(OUT / "preregistration.json"), arms=arms,
          cpu_samples=readings, detected_active_builds=detected_builds))
    return int(bool(detected_builds) or any(arm["error"] for arm in arms))


if __name__ == "__main__":
    raise SystemExit(main())
