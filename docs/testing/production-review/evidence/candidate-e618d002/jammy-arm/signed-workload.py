"""Exercise freshly signed WASI on genuine Jammy ARM64 and amd64 userspaces using only a shared private loopback."""
import datetime
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import stat
import sys
import tarfile
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

W=Path(__file__).resolve().parent
P=W/"proof"; S=W/"source"; R=Path("/workspace/Entanglement")
C="e618d002f4c9b2cea6ee64d98bd475f14dc23e32"
SRC="sha256:7f3b694d9292a7d47e4ee5f1e3c34356b225ea7019540a8dc0230cc53d4a8317"
IMAGE={"arm":"ubuntu@sha256:2926e8e6ef0b816e19849e33ccc728c72b921a428286e6595d52fa92c5716626","x86":"sha256:4c738ec33362ed21d54f5e6ca4eadc9f2707fd6516cd7eb5be2a772dfdfaa938"}
Q="/workspace/entangle-mix-296b.3eCSwyYF/emulator/qemu-aarch64"
def utc(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def sha(f):
 with f.open("rb") as fd:return hashlib.file_digest(fd,"sha256").hexdigest()
def run(args,check=True,timeout=100):
 res=subprocess.run(list(map(str,args)),text=True,cwd=S,capture_output=True,timeout=timeout)
 if check and res.returncode:raise RuntimeError(f"{args}: exit {res.returncode}. {res.stderr.strip()[-1400:]} {res.stdout.strip()[-300:]}")
 return res
def stamp():
 assert run(["git","rev-parse","HEAD"]).stdout.strip()==C
 s=run([sys.executable,"scripts/production_score.py","--source-id"]).stdout.strip()
 assert s==SRC
 return s
def extract(archive,manifest,target):
 assert manifest["sha256"]==sha(archive) and manifest["source_commit"]==C and manifest["source_id"]==manifest["source_after"]==SRC
 binaries={}
 with tarfile.open(archive,"r:gz") as tg:
  for name in ("entangle","entangled"):
   rows=[x for x in tg.getmembers() if x.name==f"{archive.name.removesuffix('.tar.gz')}/{name}" and x.isfile()]
   assert len(rows)==1
   with tg.extractfile(rows[0]) as r,(target/name).open("xb") as w:shutil.copyfileobj(r,w)
   binaries[name]=sha(target/name)
   assert binaries[name]==manifest["files_sha256"][name]
   (target/name).chmod(0o755)
 return binaries

def main():
 if len(sys.argv)!=3: raise ValueError("usage: signed-workload.py /path/to/amd64/archive.tar.gz /path/to/arm64/archive.tar.gz")
 artifacts={"x86":Path(sys.argv[1]).resolve(strict=True),"arm":Path(sys.argv[2]).resolve(strict=True)}
 manifest_paths={"x86":R/"docs/testing/production-review/evidence/candidate-e618d002/jammy-x86/jammy-linux-archive.json","arm":artifacts["arm"].with_name("verification.json")}
 manifests={k:json.loads(v.read_bytes()) for k,v in manifest_paths.items()}
 started=utc();src=stamp()
 wasm=R/"plugins/json-pointer/target/wasm32-wasip2/release/entangle_json_pointer.wasm"
 assert sha(wasm)=="ce0711a821a91f7612bd2337581483bba736f2da6da47b4fd34d492738ae35fb"
 assert sha(Path(Q))==json.loads((P/"seed-hashes.json").read_bytes())["qemu_sha256"]
 qemu_version=run([Q,"--version"]).stdout.splitlines()[0]
 controls={}; nodes={}; cids={}; procs={}; state={}; binaries={}; commands=[]; container_records={}
 with tempfile.TemporaryDirectory(prefix="entangle-arm-jammy-roles-") as private, ExitStack() as cleanup:
  td=Path(private); work=td/"public";work.mkdir(mode=0o755)
  wasm_copy=work/"json-pointer.wasm";shutil.copyfile(wasm,wasm_copy);wasm_copy.chmod(0o644)
  prepared=work/"json-pointer";shutil.copytree(S/"plugins/json-pointer",prepared)
  for role in ("x86","arm"):
   data=td/role;data.mkdir(mode=0o700);state[role]=data
   bdir=work/role;bdir.mkdir();binaries[role]=extract(artifacts[role],manifests[role],bdir)
   arm=role=="arm"; plat="arm64" if arm else "amd64"
   net="container:"+cids["x86"] if arm else "none"
   args=["docker","create","--pull=never","--platform=linux/"+plat,"--name","entangle-jammy-abi-"+role+"-"+secrets.token_hex(3),"--network",net,"--read-only","--cap-drop=ALL","--security-opt","no-new-privileges","--user","1000:1000","--tmpfs","/tmp:rw,mode=1777,nosuid,nodev","--mount",f"type=bind,src={data},dst=/state","--mount",f"type=bind,src={work},dst=/fixtures,readonly","--mount",f"type=bind,src={bdir},dst=/app,readonly"]
   if arm:args+=["--mount",f"type=bind,src={Q},dst=/qemu-aarch64,readonly","--entrypoint","/qemu-aarch64",IMAGE[role],"-L","/","/usr/bin/sleep","infinity"]
   else:args+=["--entrypoint","/usr/bin/sleep",IMAGE[role],"infinity"]
   cid=run(args).stdout.strip();cids[role]=cid
   cleanup.callback(run,["docker","rm","-f",cid],False)
   assert run(["docker","start",cid]).stdout.strip()==cid
   observed=json.loads(run(["docker","inspect",cid]).stdout)[0]
   expected_image="sha256:c6ba99469732c44e19b2d13750adde7d93a4e2a188caf797578c42356313280f" if arm else IMAGE["x86"]
   assert observed["Image"]==expected_image
   assert observed["HostConfig"]["NetworkMode"]==net
   assert observed["HostConfig"]["ReadonlyRootfs"] and not observed["HostConfig"]["Privileged"]
   container_records[role]=dict(image_id=observed["Image"],network_mode=net,readonly_rootfs=True)
  def execargs(role,*args):
   launch=["docker","exec","-e","HOME=/state","-e","TOKIO_WORKER_THREADS=2","-e","RAYON_NUM_THREADS=2","-e","ENTANGLE_ALLOW_LOCAL=0",cids[role]]
   if role=="arm":launch+=["/qemu-aarch64","-L","/"]
   command=launch+list(args)
   commands.append(dict(role=role,argv=command))
   return command
  def cli(role,*args,**kw):return run(execargs(role,"/app/entangle",*args),**kw)
  for role in ("x86","arm"):
   libc=run(execargs(role,"/usr/bin/getconf","GNU_LIBC_VERSION")).stdout.strip()
   platform=run(execargs(role,"/usr/bin/uname","-m")).stdout.strip()
   assert libc=="glibc 2.35" and platform==("aarch64" if role=="arm" else "x86_64")
   os_release=run(execargs(role,"/usr/bin/cat","/etc/os-release")).stdout
   assert 'ID=ubuntu' in os_release.splitlines() and 'VERSION_ID="22.04"' in os_release.splitlines()
   dpkg_arch=run(execargs(role,"/usr/bin/dpkg","--print-architecture")).stdout.strip()
   assert dpkg_arch==("arm64" if role=="arm" else "amd64")
   routes=run(execargs(role,"/usr/bin/cat","/proc/net/route")).stdout.splitlines()
   assert len(routes)==1
   namespace=run(execargs(role,"/usr/bin/readlink","/proc/self/ns/net")).stdout.strip()
   assert re.fullmatch(r"net:\[\d+\]",namespace)
   container_records[role]["network_namespace"]=namespace
   cli_version=cli(role,"--version").stdout.strip()
   daemon_version=run(execargs(role,"/app/entangled","--version")).stdout.strip()
   assert cli_version=="entangle 0.1.0" and daemon_version=="entangled 0.1.0"
   cli(role,"init","--non-interactive")
   built=cli(role,"plugins","build","/fixtures/json-pointer","--wasm","/fixtures/json-pointer.wasm","--out","/state/signed").stdout
   public=re.search(r"entangle keyring add ([a-f0-9]{64}) --name",built)[1]
   plugin=re.search(r"entangle plugins invoke ([^ ]+) --input",built)[1]
   assert re.fullmatch(r"[a-f0-9]{32}/json-pointer@0.1.0",plugin)
   signed=state[role]/"signed"
   assert sha(signed/"plugin.wasm")==sha(wasm)
   signature_evidence={}
   for name in ("entangle.toml","plugin.wasm.sig"):
    output=P/(role+"-signed-"+name)
    with output.open("xb") as archive:archive.write((signed/name).read_bytes())
    signature_evidence[output.name]=sha(output)
   nodes[role]=dict(public=public,peer=plugin.split("/")[0],plugin=plugin,glibc=libc,target=platform,dpkg_arch=dpkg_arch,os_release=os_release,route_table=routes,cli_version=cli_version,daemon_version=daemon_version,signature_evidence=signature_evidence,port=18443 if role=="arm" else 28443)
  assert nodes["arm"]["public"]!=nodes["x86"]["public"]
  assert container_records["arm"]["network_namespace"]==container_records["x86"]["network_namespace"]
  for role,other in (("arm","x86"),("x86","arm")):
   n,p=nodes[role],nodes[other]
   cli(role,"mesh","trust",p["peer"],"--public-key-hex",p["public"],"--display-name",other)
   (state[role]/".entangle/config.toml").write_text(f'[mesh]\ntransports=["iroh"]\nmulti_node=true\n[scheduler]\nrelay=false\nbind="127.0.0.1:{n["port"]}"\npeers=["{p["public"]}@127.0.0.1:{p["port"]}"]\n')
  def stop(role):
   proc=procs[role]
   if proc.poll() is None:
    pid=(state[role]/"daemon.pid").read_text().strip();assert pid.isdigit() and int(pid)>1
    r=run(execargs(role,"/bin/dash","-c",'kill -TERM "$1"',"stop",pid),False)
    if r.returncode:print("daemon signal error",role,r.stderr,file=sys.stderr)
   rc=proc.wait(timeout=45);nodes[role]["daemon_exit"]=rc
   assert rc==0,(role,rc)
  for role in ("arm","x86"):
   extra=["/qemu-aarch64","-L","/"] if role=="arm" else []
   launch=execargs(role,"/bin/dash","-ec",'echo $$ > /state/daemon.pid; exec "$@"',"daemon",*extra,"/app/entangled","run")
   log=cleanup.enter_context((P/(role+"-workload-daemon.log")).open("xb"))
   procs[role]=subprocess.Popen(launch,stdout=log,stderr=subprocess.STDOUT,cwd=S)
   cleanup.callback(stop,role)
   deadline=time.monotonic()+60
   while time.monotonic()<deadline:
    if (state[role]/".entangle/sock").is_socket():break
    assert procs[role].poll() is None
    time.sleep(.15)
   else:raise TimeoutError(role+" local RPC did not become ready")
   socket=(state[role]/".entangle/sock").stat()
   assert stat.S_ISSOCK(socket.st_mode) and socket.st_uid==1000
   nodes[role]["rpc_socket"]=dict(container_path="/state/.entangle/sock",inode=socket.st_ino,device=socket.st_dev,mode=oct(stat.S_IMODE(socket.st_mode)),uid=socket.st_uid,gid=socket.st_gid)
   status=json.loads(cli(role,"mesh","status","--json").stdout)
   assert status["local_peer_id"]==nodes[role]["peer"] and status["trusted_peer_count"]==1 and status["transports_active"]==["iroh"]
   nodes[role]["status"]=status
  assert (nodes["arm"]["rpc_socket"]["device"],nodes["arm"]["rpc_socket"]["inode"])!=(nodes["x86"]["rpc_socket"]["device"],nodes["x86"]["rpc_socket"]["inode"])
  udp_table=run(execargs("x86","/usr/bin/cat","/proc/net/udp")).stdout.splitlines()
  udp_addresses={row.split()[1] for row in udp_table[1:] if row.strip()}
  for role,n in nodes.items():
   expected_udp=f"0100007F:{n['port']:04X}"
   assert expected_udp in udp_addresses
   n["scheduler_udp_local_endpoint"]=f"127.0.0.1:{n['port']}"
  def listed(role):return json.loads(cli(role,"plugins","list","--json").stdout)["plugins"]
  def counts():
   return {r:sum(int(v) for v in re.findall(r'^entangle_wasm_invocation_seconds_count\{[^}]*\} (\d+)$',cli(r,"metrics").stdout,re.M)) for r in nodes}
  def nonce_input():
   val=secrets.token_hex(16)
   return json.dumps({"pointer":"/items/0/value","data":{"items":[{"value":val}]}}),json.dumps(val)
  arm=nodes["arm"];bad=cli("arm","plugins","load","/state/signed",check=False)
  assert bad.returncode and re.search("trust|publisher|keyring|verification key",bad.stderr,re.I) and listed("arm")==[]
  cli("arm","keyring","add",arm["public"],"--name","Signed ARM test publisher");cli("arm","plugins","load","/state/signed")
  inp,want=nonce_input();r=cli("arm","plugins","invoke",arm["plugin"],"--input",inp,"--raw")
  local_after=counts()
  assert r.stdout==want and local_after=={"x86":0,"arm":1}
  controls["local_arm"]=dict(before_trust_denied_exit=bad.returncode,before_trust_diagnostic=bad.stderr.strip(),actual=r.stdout,expected=want,plugin=arm["plugin"],worker_counts_after=local_after)
  def dispatch(origin,target):
   n=nodes[target]; before=counts();assert n["plugin"] not in listed(origin)
   inp,want=nonce_input()
   deadline=time.monotonic()+60
   selection_retries=[]
   while True:
    r=cli(origin,"compute","dispatch",n["plugin"],"--raw","--input",inp,"--timeout-ms","30000","--cpu-cores","0.01","--integrity","trusted-executor","--allow",n["peer"],check=False)
    if r.returncode==0:break
    if time.monotonic()>=deadline or not re.search("no live workers|no worker satisfies",r.stderr):
     raise RuntimeError(f"{origin} to {target} dispatch failed: {r.stderr}")
    selection_retries.append(dict(exit_code=r.returncode,diagnostic=r.stderr.strip()))
    time.sleep(.2)
   chosen=re.search(r"^Chosen: ([a-f0-9]{32}) ",r.stderr,re.M)[1];after=counts()
   assert chosen==n["peer"] and r.stdout==want and after==dict(before,**{target:before[target]+1})
   controls[origin+"_to_"+target]=dict(plugin=n["plugin"],requested_peer=n["peer"],chosen_peer=chosen,selection_retries=selection_retries,route=r.stderr.strip(),actual=r.stdout,expected=want,worker_counts_before=before,worker_counts_after=after,workload_missing_on_coordinator=True)
  dispatch("x86","arm")
  x86=nodes["x86"];cli("x86","keyring","add",x86["public"],"--name","Signed x86 test publisher");cli("x86","plugins","load","/state/signed")
  dispatch("arm","x86")
 record=dict(source_commit=C,source_before=src,source_after=stamp(),started_utc=started,finished_utc=utc(),exit_code=0,host_machine=os.uname().machine,physical_hosts=1,scope="One x86_64 Linux host. Two Ubuntu 22.04 userspaces, x86 native and AArch64 explicitly emulated using QEMU, private loopback QUIC.",role_images=IMAGE,container_ids=cids,containers=container_records,container_commands=commands,archive_receipts_sha256={k:sha(v) for k,v in manifest_paths.items()},archives_sha256={r:sha(a) for r,a in artifacts.items()},archive_executables_sha256=binaries,qemu_sha256=sha(Path(Q)),qemu_version=qemu_version,daemon_logs_sha256={role:sha(P/(role+"-workload-daemon.log")) for role in nodes},wasm_sha256=sha(wasm),nodes=nodes,assertions=controls,driver_sha256=sha(Path(__file__)))
 with (P/"signed-workload.json").open("x") as f:json.dump(record,f,indent=2);f.write("\n")
 print("Passed denied-before-trust, signed ARM WASI, x86→ARM and ARM→x86 nonce, identity and worker-counter assertions.")
if __name__=="__main__":main()
