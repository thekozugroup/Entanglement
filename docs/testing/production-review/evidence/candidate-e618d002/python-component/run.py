"""Exercise the Python WIT guest through two isolated release daemons."""
from contextlib import ExitStack
import argparse
import importlib.util
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import tomllib


HERE = Path(__file__).resolve().parent
CANDIDATE = HERE.parent
spec = importlib.util.spec_from_file_location("nodes", CANDIDATE / "auth-live.py")
mesh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mesh)


def completions(node):
    metrics = node.rpc("metrics")["result"]
    return sum(int(v) for v in re.findall(r"(?m)^entangle_wasm_invocation_seconds_count\{[^}]*\} (\d+)$", metrics))


def load(node, package):
    return subprocess.run(
        [node.bins / "entangle", "plugins", "load", package],
        env=node.env, timeout=150, capture_output=True, text=True,
    )


def run(component):
    archive = json.loads((CANDIDATE / "linux-archive.json").read_bytes())
    bins = mesh.REPO / "target/release"
    before = mesh.facts(bins)
    assert {name: archive["files_sha256"][name] for name in before["binary_sha256"]} == before["binary_sha256"]
    assert archive["source_id"] == before["source_id"]
    with tempfile.TemporaryDirectory(prefix="ent-pyw-") as temp, ExitStack() as cleanup:
        coordinator, worker = [mesh.Node(bins, Path(temp), name) for name in ("coordinator", "worker")]
        for node, other in ((coordinator, worker), (worker, coordinator)):
            cleanup.callback(node.stop)
            node.pair(other)
            node.configure([other])
            node.start()
            assert mesh.sha(Path("/proc") / str(node.proc.pid) / "exe") == before["binary_sha256"]["entangled"]
        package = Path(temp) / "signed"
        build = coordinator.cli("plugins", "build", HERE, "--wasm", component, "--out", package)
        public = re.search(r"entangle keyring add ([a-f0-9]{64}) --name", build).group(1)
        plugin_id = tomllib.loads((package / "entangle.toml").read_text())["plugin"]["id"]
        denied = load(worker, package)
        assert denied.returncode and re.search("trust|publisher|keyring|verification key", denied.stderr, re.I), denied
        worker.cli("keyring", "add", public, "--name", "Python fixture publisher")
        accepted = load(worker, package)
        assert accepted.returncode == 0, accepted.stderr
        assert plugin_id in worker.rpc("plugins/list")["result"]["plugins"]
        assert plugin_id not in coordinator.rpc("plugins/list")["result"]["plugins"]

        def dispatch(batch):
            payload = json.dumps(batch, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            return coordinator.rpc("compute/dispatch", {
                "plugin_id": plugin_id, "input": list(payload), "timeout_ms": 15000,
                "cpu_cores": 0.01, "memory_bytes": 0, "gpu_required": False, "gpu_vram_min_bytes": 0,
                "integrity": {"kind": "trusted-executor", "allowlist": [worker.peer]},
            })

        nonce = secrets.token_hex(16)
        batch = {"series": "供給温度 °C", "nonce": nonce, "readings": [-9, 14, 0, 11, 25, 13]}
        baseline = [completions(coordinator), completions(worker)]
        result = dispatch(batch)
        assert "result" in result, result
        output = json.loads(bytes(result["result"]["output"]))
        assert result["result"]["chosen_peer"] == worker.peer
        assert output == {"series": batch["series"], "nonce": nonce, "count": 6, "sum": 54,
                          "min": -9, "max": 25, "plugin": plugin_id}
        after = [completions(coordinator), completions(worker)]
        assert after == [baseline[0], baseline[1] + 1]
        invalid = dispatch({**batch, "readings": [True]})
        assert "result" not in invalid and "invalid-input: readings must be integers" in invalid["error"]["message"], invalid
        inputs = {f.name: mesh.sha(f) for f in package.iterdir() if f.is_file()}
        assert inputs["plugin.wasm"] == mesh.sha(component)
        result = {
            "source_commit": before["commit"], "source_before": before["source_id"],
            "archive_sha256": archive["sha256"], "binary_sha256": before["binary_sha256"],
            "scope": "Two release daemons on one Linux x86-64 host, direct authenticated QUIC.",
            "package_files_sha256": inputs, "component_bytes": component.stat().st_size,
            "coordinator": coordinator.peer, "worker": worker.peer, "publisher_public_key": public,
            "untrusted_load": {"exit_code": denied.returncode, "stderr": denied.stderr.strip()},
            "request": batch, "response": output, "chosen_peer": worker.peer,
            "completion_counts": {"order": ["coordinator", "worker"], "before": baseline, "after_success": after},
            "invalid_batch_error": invalid["error"],
        }
    end = mesh.facts(bins)
    assert end["commit"] == before["commit"] and end["binary_sha256"] == before["binary_sha256"]
    result.update(source_after=end["source_id"], started_utc=before["utc"], finished_utc=end["utc"], exit_code=0)
    with (HERE / "result.json").open("x") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print("Remote Python aggregate and invalid-input response verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("component", type=Path)
    run(parser.parse_args().component.resolve(strict=True))
