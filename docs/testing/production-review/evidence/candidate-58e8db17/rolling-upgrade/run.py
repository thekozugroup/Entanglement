"""Exercise a two-node rolling upgrade using the released-candidate Linux archives."""
import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import secrets
import shutil
import tempfile
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
CANDIDATE = HERE.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mesh = load("rolling_nodes", CANDIDATE / "auth-live.py")
release = load("rolling_archives", CANDIDATE / "performance/run.py")


def signed_stream(sender, worker):
    task_id = uuid.uuid4()
    publisher, package = worker.stream.split("/")
    name, version = package.split("@")
    lines = [f"rolling-{n}-{secrets.token_hex(4)}\n".encode() for n in range(3)]
    task = {
        "id": str(task_id),
        "plugin": {"publisher": publisher, "name": name, "version": version},
        "resources": {"cpu_cores": 0.01, "gpu": None, "npu": None, "memory_bytes": 0,
                      "network_bandwidth_bps": 0},
        "integrity": {"kind": "trusted-executor", "allowlist": [list(bytes.fromhex(worker.peer))]},
        "timeout_ms": 10000, "partial_result": "keep-signed",
        "channel": {"credit_window": 1, "max_chunk_bytes": 32,
                    "max_total_bytes": 512, "heartbeat_ms": 5000},
    }
    opened = sender.rpc("compute/stream/open", {"task": task, "input": list(b"".join(lines))})
    mesh.require("result" in opened, f"stream admission failed: {opened}")
    handle = opened["result"]
    mesh.require(bytes(handle["executor"]).hex() == worker.peer, "incorrect stream worker")
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(worker.public))
    chunks = []
    deadline = time.monotonic() + 20
    try:
        while time.monotonic() < deadline:
            event = sender.rpc("compute/stream/read", handle["session"])["result"]
            if event["kind"] in ("waiting", "stalled"):
                continue
            if event["kind"] == "finished":
                break
            seq = len(chunks)
            mesh.require(seq < len(lines) and event["kind"] == "chunk" and event["seq"] == seq,
                         "unexpected stream sequence")
            payload = bytes(event["bytes"])
            mesh.require(payload == lines[seq], "incorrect stream payload")
            digest = hashlib.sha256(payload).digest()
            message = (b"entangle/stream/chunk/1\0" + task_id.bytes + seq.to_bytes(8, "big")
                       + event["timestamp_ms"].to_bytes(8, "big") + digest)
            signature = bytes(event["signature"])
            key.verify(signature, message)
            chunks.append({"seq": seq, "timestamp_ms": event["timestamp_ms"],
                           "payload": payload.decode(), "signature_hex": signature.hex()})
        else:
            raise RuntimeError("stream exceeded its deadline")
    finally:
        sender.rpc("compute/stream/close", handle["session"])
    mesh.require(len(chunks) == len(lines), "incomplete signed stream")
    return {"task_id": str(task_id), "executor": worker.peer,
            "worker_public_key_hex": worker.public, "chunks": chunks}


def remote_greeting(sender, worker, stage):
    deadline = time.monotonic() + 20
    readiness_replies = []
    while True:
        try:
            result = mesh.call(sender, worker, stage, positive=True)
            result["preplacement_refusals"] = readiness_replies
            return result
        except RuntimeError as error:
            message = str(error)
            if ("no live workers" not in message and "no known network address" not in message) or time.monotonic() >= deadline:
                raise
            readiness_replies.append(message)
            time.sleep(0.1)


def durable(node):
    return {name: mesh.sha(node.state / name)
            for name in ("identity.key", "config.toml", "keyring.toml", "peers.toml")}


def save(report):
    temp = HERE / "result.pending"
    with temp.open("w") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    temp.replace(HERE / "result.json")


def run(report):
    plan_path = CANDIDATE / "performance/preregistration.json"
    plan = json.loads(plan_path.read_bytes())
    source = release.source()
    mesh.require(source == {"commit": mesh.COMMIT, "source_id": mesh.SOURCE}, "source differs")
    if shutil.which("b3sum"):
        release.B3SUM = shutil.which("b3sum")
    report.update(source_before=source, runner_sha256=mesh.sha(Path(__file__)),
                  archive_plan_sha256=mesh.sha(plan_path))
    with tempfile.TemporaryDirectory(prefix="ent-roll-") as scratch, contextlib.ExitStack() as cleanup:
        base = Path(scratch)
        dirs = {label: base / label for label in ("A", "B")}
        archives = {label: release.verify_archive(plan["archives"][label], dirs[label]) for label in dirs}
        report["archives"] = archives
        nodes = [mesh.Node(dirs["A"], base, name) for name in ("west", "east")]
        for node, other in zip(nodes, reversed(nodes)):
            cleanup.callback(node.stop)
            node.hello = node.package("hello-world", "hello-pong.wasm")
            node.stream = node.package("stream-lines", "stream-lines.wasm")
            node.pair(other)
            node.configure([other])
        previous_state = [durable(node) for node in nodes]
        for index, name in enumerate(("both-previous", "mixed", "both-patched")):
            labels = [("A" if index < 2 else "B"), ("A" if index == 0 else "B")]
            if index == 0:
                for node in nodes:
                    node.start()
            else:
                changed = nodes[2 - index]
                changed.stop()
                changed.bins = dirs["B"]
                changed.start()
            stage = {"state": name, "nodes": {}, "dispatches": [], "streams": []}
            report["stages"].append(stage)
            save(report)
            for node, other, label, original in zip(nodes, reversed(nodes), labels, previous_state):
                process_hash = mesh.sha(Path("/proc") / str(node.proc.pid) / "exe")
                mesh.require(process_hash == archives[label]["elf"]["entangled"]["sha256"],
                             "process hash differs from archive")
                mesh.require(durable(node) == original, "persisted node state changed during upgrade")
                loaded = node.rpc("plugins/list")["result"]["plugins"]
                mesh.require(node.stream in loaded and node.hello in loaded, "old signed plugins missing")
                mesh.require(other.stream not in loaded and other.hello not in loaded,
                             "counterpart signed package was available locally")
                stage["nodes"][node.name] = {"peer": node.peer, "pid": node.proc.pid,
                                             "daemon_sha256": process_hash, "persisted_state_equal": True}
            for sender, worker in zip(nodes, reversed(nodes)):
                stage["dispatches"].append(remote_greeting(sender, worker, name))
                save(report)
                stage["streams"].append(signed_stream(sender, worker))
                save(report)
        west, east = nodes
        west.cli("mesh", "revoke", east.peer)
        report["after_revocation"] = [mesh.call(west, east, "after revocation"),
                                      mesh.call(east, west, "after revocation")]
    report["source_after"] = release.source()
    mesh.require(report["source_after"] == source, "source changed during upgrade")


def main():
    output = HERE / "result.json"
    with output.open("x") as stream:
        stream.write("{}\n")
    report = {"started_utc": release.utc(), "status": "running", "stages": []}
    save(report)
    try:
        run(report)
    except BaseException as error:
        report.update(status="failed", exit_code=1, error=f"{type(error).__name__}: {error}")
        raise
    else:
        report.update(status="passed", exit_code=0)
    finally:
        report["finished_utc"] = release.utc()
        save(report)
    print("Verified six dispatches, six signed streams and two post-revocation refusals.")


if __name__ == "__main__":
    main()
