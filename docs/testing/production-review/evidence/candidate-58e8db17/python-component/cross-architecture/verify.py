"""Reconstruct the public v2 signature and compare reciprocal raw CLI evidence."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

here = Path(__file__).resolve().parent
attempt = here / "attempt-1"
wasm, b3 = map(Path, sys.argv[1:])
sha = lambda blob: hashlib.sha256(blob).hexdigest()
def digest(blob, *opts):
    return subprocess.check_output([b3, "--raw", *opts], input=blob)

raw = (attempt / "result.json").read_bytes()
receipt = json.loads(raw)
assert receipt["exit_code"] == 0 and receipt["source_before"] == receipt["source_after"]
public = bytes.fromhex(receipt["publisher_public_key"])
manifest = (attempt / "entangle.toml").read_bytes()
sig = (attempt / "plugin.wasm.sig").read_bytes()
artifact = wasm.read_bytes()
for name, blob in (("plugin.wasm",artifact),("entangle.toml",manifest),("plugin.wasm.sig",sig)):
    assert sha(blob) == receipt["package_files_sha256"][name]
assert sha(artifact) == json.loads((here.parent / "result.json").read_bytes())["package_files_sha256"]["plugin.wasm"]
s = tomllib.loads(sig.decode())
assert s["version"] == 2 and s["algorithm"] == "ed25519"
fingerprint = digest(public)[:16].hex()
plugin = tomllib.loads(manifest.decode())["plugin"]["id"]
assert fingerprint == s["publisher_fingerprint"] == plugin.split("/")[0] and plugin == receipt["plugin"]
ah, mh = digest(artifact), digest(manifest)
assert (ah.hex(),mh.hex()) == (s["artifact_blake3"],s["manifest_blake3"])
msg = digest(ah+mh,"--derive-key","entangle-signing 2026 artifact+manifest bundle v2")
with tempfile.TemporaryDirectory() as tmp:
    t = Path(tmp)
    (t/"pub").write_bytes(bytes.fromhex("302a300506032b6570032100")+public)
    (t/"msg").write_bytes(msg)
    (t/"sig").write_bytes(bytes.fromhex(s["signature"]))
    verification = subprocess.check_output(["openssl","pkeyutl","-verify","-pubin","-keyform","DER","-inkey",t/"pub",
                                            "-rawin","-in",t/"msg","-sigfile",t/"sig"],text=True).strip()
steps = [json.loads(line) for line in (attempt/"steps.jsonl").read_text().splitlines()]
counts = {}
roles = {}
for step in steps:
    tag = step["stage"]
    if tag.endswith("-uname"):
        roles[tag.split("-")[0]] = step["stdout"].strip()
    if tag.endswith(" metrics"):
        counts.setdefault(tag.split()[0],[]).append(sum(map(int,re.findall(r"^entangle_wasm_invocation_seconds_count\{[^}]*\} (\d+)$",step["stdout"],re.M))))
assert roles == {"arm":"aarch64","x86":"x86_64"}
assert all(len(v)==4 for v in counts.values())
checks=[]
for i,(origin,target) in enumerate((("arm","x86"),("x86","arm"))):
    peer = receipt["nodes"][target]["peer"]
    requests = [s for s in steps if s["stage"].startswith(origin+" compute dispatch ")]
    good, = [s for s in requests if s["exit_code"]==0]
    assert good["stage"].endswith("--allow "+peer) and good["stderr"].startswith("Chosen: "+peer+" ")
    batch = json.loads(good["stage"].split("--input ",1)[1].split(" --timeout-ms",1)[0])
    readings = batch["readings"]
    assert json.loads(good["stdout"]) == dict(series=batch["series"],nonce=batch["nonce"],count=len(readings),sum=sum(readings),
                                              min=min(readings),max=max(readings),plugin=plugin)
    bad, = [s for s in requests if s["exit_code"] and "invalid-input: readings must be integers" in s["stderr"]]
    assert "peer "+peer+" rejected" in bad["stderr"]
    delta = {role:v[2*i+1]-v[2*i] for role,v in counts.items()}
    assert delta == {origin:0,target:1}
    checks.append(dict(origin=origin,target=target,chosen_peer=peer,invocation_deltas=delta,typed_invalid=True))
print(json.dumps(dict(source_id=receipt["source_before"],result_sha256=sha(raw),steps_sha256=sha((attempt/"steps.jsonl").read_bytes()),
    artifact_sha256=sha(artifact),manifest_sha256=sha(manifest),artifact_blake3=ah.hex(),manifest_blake3=mh.hex(),bundle_digest=msg.hex(),
    publisher_public=public.hex(),fingerprint=fingerprint,openssl=verification,openssl_version=subprocess.check_output(["openssl","version"],text=True).strip(),
    architectures=roles,archive_inputs=receipt["archives"],directions=checks),indent=2))
