"""One real signed JSON Pointer invocation on a mutually trusted loopback peer inside Jammy."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

inputs=Path("/inputs/e618d002-x86")
cli_sha,daemon_sha=sys.argv[1:]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
assert os.getuid()==65534
assert len(Path("/proc/net/route").read_text().splitlines())==1
assert subprocess.check_output(["getconf","GNU_LIBC_VERSION"],text=True).strip()=="glibc 2.35"
wasm=inputs/"json-pointer.wasm"
assert sha(wasm)=="ce0711a821a91f7612bd2337581483bba736f2da6da47b4fd34d492738ae35fb"
with tempfile.TemporaryDirectory(prefix="native-signed-",dir="/private") as tmp, ExitStack() as stack:
    base=Path(tmp)
    with tarfile.open(inputs/"tested-archive.tar.gz") as archive:
        for name,digest in (("entangle",cli_sha),("entangled",daemon_sha)):
            matches=[member for member in archive.getmembers() if member.isfile() and Path(member.name).name==name]
            assert len(matches)==1
            dest=base/name
            with archive.extractfile(matches[0]) as f:dest.write_bytes(f.read())
            dest.chmod(0o700);assert sha(dest)==digest
    nodes={}
    history=[]
    def cli(role,*args,check=True):
        command=[str(base/"entangle"),*map(str,args)]
        res=subprocess.run(command,env=nodes[role]["env"],capture_output=True,text=True,timeout=40)
        history.append({"role":role,"argv":command,"returncode":res.returncode})
        if check and res.returncode:
            raise RuntimeError(str(command)+": "+res.stderr[-1400:])
        return res
    def terminate(proc):
        proc.terminate()
        try:proc.wait(15)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()
    for role in ("worker","coordinator"):
        home=base/role;home.mkdir()
        node={"env":{**os.environ,"HOME":str(home),"TOKIO_WORKER_THREADS":"2","RAYON_NUM_THREADS":"2","ENTANGLE_ALLOW_LOCAL":"0"}}
        nodes[role]=node
        cli(role,"init","--non-interactive")
        result=cli(role,"plugins","build",inputs/"json-pointer","--wasm",wasm,"--out",base/("signed-"+role)).stdout
        node["public"]=re.search(r"entangle keyring add ([a-f0-9]{64}) --name",result)[1]
        node["plugin"]=re.search(r"entangle plugins invoke ([^ ]+) --input",result)[1]
        node["peer"]=node["plugin"].split("/")[0]
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1",0));node["port"]=sock.getsockname()[1]
    assert nodes["worker"]["peer"]!=nodes["coordinator"]["peer"]
    assert nodes["worker"]["port"]!=nodes["coordinator"]["port"]
    for role,other in (("worker","coordinator"),("coordinator","worker")):
        n=nodes[role];peer=nodes[other]
        cli(role,"mesh","trust",peer["peer"],"--public-key-hex",peer["public"],"--display-name",other)
        home=Path(n["env"]["HOME"])
        (home/".entangle/config.toml").write_text('[mesh]\ntransports=["iroh"]\nmulti_node=true\n[scheduler]\nrelay=false\n'
              +f'bind="127.0.0.1:{n["port"]}"\n' +f'peers=["{peer["public"]}@127.0.0.1:{peer["port"]}"]\n')
        log=stack.enter_context((base/(role+".log")).open("wb"))
        proc=subprocess.Popen([base/"entangled","run"],env=n["env"],stdout=log,stderr=log)
        stack.callback(terminate,proc);end=time.monotonic()+45
        while not (home/".entangle/sock").is_socket():
            if proc.poll() is not None or time.monotonic()>end:raise RuntimeError((base/(role+".log")).read_text())
            time.sleep(.1)
        status=json.loads(cli(role,"mesh","status","--json").stdout)
        assert status["local_peer_id"]==n["peer"] and status["transports_active"]==["iroh"]
    w=nodes["worker"];plugin=w["plugin"];signed=base/"signed-worker"
    denied=cli("worker","plugins","load",signed,check=False)
    assert denied.returncode and re.search(r"trust|publisher|keyring|verification key",denied.stderr,re.I),denied
    cli("worker","keyring","add",w["public"],"--name","Portable local test publisher")
    cli("worker","plugins","load",signed)
    def plugins(role):return json.loads(cli(role,"plugins","list","--json").stdout)["plugins"]
    assert plugins("coordinator")==[] and plugins("worker")==[plugin]
    def count(role):
        value=cli(role,"metrics").stdout
        return sum(int(v) for v in re.findall(r'^entangle_wasm_invocation_seconds_count\{[^}]*\} (\d+)$',value,re.M))
    before={r:count(r) for r in nodes}
    assert before=={"worker":0,"coordinator":0}
    nonce=secrets.token_hex(16)
    payload=json.dumps({"pointer":"/items/0/value","data":{"items":[{"value":nonce}]}})
    end=time.monotonic()+45
    while True:
        res=cli("coordinator","compute","dispatch",plugin,"--raw","--input",payload,"--timeout-ms","30000","--cpu-cores","0.01",
                "--integrity","trusted-executor","--allow",w["peer"],check=False)
        if res.returncode==0:break
        if time.monotonic()>end or not ("no live workers" in res.stderr or "no worker satisfies" in res.stderr):raise RuntimeError(res.stderr)
        time.sleep(.15)
    chosen=re.search(r'^Chosen: ([a-f0-9]{32}) ',res.stderr,re.M)[1]
    after={r:count(r) for r in nodes}
    assert chosen==w["peer"] and res.stdout==json.dumps(nonce) and after=={"worker":1,"coordinator":0}
    print(json.dumps({"cli_sha256":cli_sha,"daemon_sha256":daemon_sha,"guest_sha256":sha(wasm),
             "guest":plugin,"coordinator":nodes["coordinator"]["peer"],"coordinator_loaded_plugins":plugins("coordinator"),"chosen_worker":chosen,
             "allowlist":[w["peer"]],"publisher_pretrust_refusal_exit":denied.returncode,"invocations_before":before,"invocations_after":after,
             "expected":json.dumps(nonce),"received":res.stdout,"route":res.stderr.strip(),"commands":history}))
