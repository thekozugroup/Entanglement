"""Run the preregistered Python component through both Jammy release daemons."""
import argparse
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import tomllib
import traceback

HERE = Path(__file__).resolve().parent
CANDIDATE = HERE.parents[1]
spec = importlib.util.spec_from_file_location("jammy", CANDIDATE / "jammy-arm/signed-workload.py")
jammy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jammy)
jammy.S = jammy.R


def exercise(archives, component, record, out):
    before = jammy.stamp()
    record.update(source_commit=jammy.C, source_before=before)
    component_hash = jammy.sha(component)
    assert component_hash == json.loads((HERE.parent / "result.json").read_bytes())["package_files_sha256"]["plugin.wasm"]
    manifests = {"x86": CANDIDATE / "jammy-x86/jammy-linux-archive.json",
                 "arm": archives["arm"].with_name("verification.json")}
    record["qemu_sha256"] = jammy.sha(Path(jammy.Q))
    assert record["qemu_sha256"] == json.loads((CANDIDATE / "jammy-arm/seed-hashes.json").read_bytes())["qemu_sha256"]
    record["qemu_version"] = jammy.run([jammy.Q, "--version"]).stdout.splitlines()[0]
    steps = open(out / "steps.jsonl", "x", buffering=1)

    def call(stage, args, timeout=30, check=True, env=None):
        start = time.monotonic()
        try:
            result = subprocess.run(args, timeout=timeout, text=True, capture_output=True, env=env)
            item = dict(exit_code=result.returncode, stdout=result.stdout, stderr=result.stderr)
        except subprocess.TimeoutExpired as exc:
            item = dict(timeout_seconds=timeout, stdout=(exc.stdout or b"").decode(errors="replace"),
                        stderr=(exc.stderr or b"").decode(errors="replace"))
            raise
        finally:
            if 'item' in locals():
                print(json.dumps(dict(stage=stage, elapsed_seconds=time.monotonic()-start, **item)), file=steps)
        if check and result.returncode:
            raise RuntimeError(f"{stage}: {result.stderr}")
        return result

    with steps, tempfile.TemporaryDirectory(prefix="ent-py-cross-") as temp, ExitStack() as cleanup:
        root = Path(temp)
        assets = root / "public"
        assets.mkdir()
        nodes, ids, binaries = {}, {}, {}
        record.update(nodes=nodes, archives={}, binaries=binaries, requests=[])
        for role, archive in archives.items():
            bindir = assets / role
            bindir.mkdir()
            manifest = json.loads(manifests[role].read_bytes())
            binaries[role] = jammy.extract(archive, manifest, bindir)
            record["archives"][role] = {"archive_sha256": manifest["sha256"], "receipt_sha256": jammy.sha(manifests[role])}
        home = root / "publisher"
        home.mkdir(mode=0o700)
        env = {**os.environ, "HOME": str(home)}
        signer = str(assets / "x86/entangle")
        call("publisher-init", [signer, "init", "--non-interactive"], env=env)
        package = assets / "signed"
        build = call("sign", [signer, "plugins", "build", str(HERE.parent), "--wasm", str(component), "--out", str(package)], env=env)
        public = re.search(r"entangle keyring add ([a-f0-9]{64}) --name", build.stdout)[1]
        plugin = tomllib.loads((package / "entangle.toml").read_text())["plugin"]["id"]
        hashes = {p.name:jammy.sha(p) for p in package.iterdir() if p.is_file()}
        assert hashes["plugin.wasm"] == component_hash
        for name in ("entangle.toml", "plugin.wasm.sig"):
            shutil.copyfile(package / name, out / name)
        record.update(package_files_sha256=hashes, publisher_public_key=public, plugin=plugin)

        def execargs(role, *args):
            return ["docker","exec","-e","HOME=/state","-e","ENTANGLE_ALLOW_LOCAL=0","-e","TOKIO_WORKER_THREADS=2","-e","RAYON_NUM_THREADS=2",ids[role],
                    *(["/qemu-aarch64","-L","/"] if role=="arm" else []),*args]

        def cli(role, *args, **kwargs):
            return call(f"{role} {' '.join(args)}", execargs(role,"/app/entangle",*args), **kwargs)

        for role in archives:
            arm = role == "arm"
            state = root / role
            state.mkdir(mode=0o700)
            net = "container:" + ids["x86"] if arm else "none"
            create = ["docker","create","--pull=never","--platform=linux/"+("arm64" if arm else "amd64"),
                      "--network",net,"--read-only","--cap-drop=ALL","--security-opt","no-new-privileges",
                      "--user","1000:1000","--cpus=2","--memory=4g","--tmpfs","/tmp:rw,mode=1777,nosuid,nodev",
                      "-v",f"{state}:/state","-v",f"{assets/role}:/app:ro","-v",f"{package}:/signed:ro"]
            if arm:
                create += ["-v",f"{jammy.Q}:/qemu-aarch64:ro","--entrypoint","/qemu-aarch64",jammy.IMAGE[role],"-L","/","/usr/bin/sleep","infinity"]
            else:
                create += ["--entrypoint","/usr/bin/sleep",jammy.IMAGE[role],"infinity"]
            cid = call(role+"-create",create).stdout.strip()
            ids[role] = cid
            cleanup.callback(call, role+"-remove", ["docker","rm","-f",cid], check=False)
            call(role+"-start",["docker","start",cid])
            machine = call(role+"-uname",execargs(role,"/usr/bin/uname","-m")).stdout.strip()
            assert machine == ("aarch64" if arm else "x86_64")
            release = call(role+"-release",execargs(role,"/usr/bin/cat","/etc/os-release")).stdout
            assert 'VERSION_ID="22.04"' in release and "ID=ubuntu" in release.splitlines()
            cli(role,"init","--non-interactive")
            key = subprocess.check_output(["openssl","pkey","-in",str(state/".entangle/identity.key"),"-pubout","-outform","DER"])[-32:].hex()
            cli(role,"keyring","add",key,"--name","test identity")
            peer = tomllib.loads((state/".entangle/keyring.toml").read_text())["entries"][0]["fingerprint"]
            nodes[role] = dict(public=key,peer=peer,port=18443 if arm else 28443,machine=machine)
        assert len({public,nodes["x86"]["public"],nodes["arm"]["public"]}) == 3
        for role, target in (("x86","arm"),("arm","x86")):
            peer = nodes[target]
            cli(role,"mesh","trust",peer["peer"],"--public-key-hex",peer["public"],"--display-name",target)
            (root/role/".entangle/config.toml").write_text(
                '[mesh]\ntransports=["iroh"]\nmulti_node=true\n[scheduler]\nrelay=false\n'
                f'bind="127.0.0.1:{nodes[role]["port"]}"\npeers=["{peer["public"]}@127.0.0.1:{peer["port"]}"]\n')
            call(role+"-daemon", ["docker","exec","-d",*execargs(role,"/app/entangled","run")[2:]])
            deadline = time.monotonic()+60
            while not (root/role/".entangle/sock").is_socket():
                if time.monotonic()>deadline:
                    raise TimeoutError(role+" daemon startup")
                time.sleep(.25)
            status = json.loads(cli(role,"mesh","status","--json").stdout)
            assert status["local_peer_id"] == nodes[role]["peer"] and status["trusted_peer_count"]==1
            cli(role,"keyring","add",public,"--name","Python fixture publisher")
            cli(role,"plugins","load","/signed",timeout=180)
            assert plugin in json.loads(cli(role,"plugins","list","--json").stdout)["plugins"]

        def counts():
            return {role:sum(map(int,re.findall(r'^entangle_wasm_invocation_seconds_count\{[^}]*\} (\d+)$',cli(role,"metrics").stdout,re.M))) for role in nodes}

        for origin,target in (("arm","x86"),("x86","arm")):
            peer = nodes[target]["peer"]
            baseline = counts()
            nonce = secrets.token_hex(16)
            batch = dict(series="供給温度 °C",nonce=nonce,readings=[-9,14,0,11,25,13])
            def dispatch(data):
                return cli(origin,"compute","dispatch",plugin,"--raw","--input",json.dumps(data,ensure_ascii=False),
                           "--timeout-ms","30000","--cpu-cores","0.01","--integrity","trusted-executor","--allow",peer,check=False,timeout=35)
            deadline = time.monotonic()+60
            while True:
                response = dispatch(batch)
                if not response.returncode or not re.search("no live workers|no worker satisfies",response.stderr):
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError("ordinary inventory poll")
                time.sleep(1)
            assert response.returncode==0,response.stderr
            chosen = re.search(r"^Chosen: ([a-f0-9]{32}) ",response.stderr,re.M)[1]
            output = json.loads(response.stdout)
            after = counts()
            assert chosen==peer and after==dict(baseline,**{target:baseline[target]+1})
            assert output==dict(series=batch["series"],nonce=nonce,count=6,sum=54,min=-9,max=25,plugin=plugin)
            invalid=dispatch({**batch,"readings":[True]})
            assert invalid.returncode and "invalid-input: readings must be integers" in invalid.stderr,invalid.stderr
            record["requests"].append(dict(origin=origin,target=target,chosen_peer=chosen,before=baseline,after=after,
                                           request=batch,response=output,typed_error=invalid.stderr.strip()))
    assert record["source_before"] == jammy.stamp()


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("x86","arm","component","out"):
        parser.add_argument(name,type=Path)
    args=parser.parse_args()
    args.out.mkdir(exist_ok=False)
    record=dict(started_utc=jammy.utc(),driver_sha256=jammy.sha(Path(__file__)),exit_code=1)
    try:
        exercise({"x86":args.x86,"arm":args.arm},args.component,record,args.out)
        record["exit_code"]=0
    except Exception:
        record["failure"]=traceback.format_exc()
        raise
    finally:
        record.update(finished_utc=jammy.utc(),source_after=jammy.stamp())
        (args.out/"result.json").write_text(json.dumps(record,indent=2,ensure_ascii=False)+"\n")
