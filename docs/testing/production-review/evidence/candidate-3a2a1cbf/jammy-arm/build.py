"""Build the frozen workspace offline for AArch64 in a privately provisioned Jammy userspace."""
from pathlib import Path
import datetime, hashlib, json, os, shutil, subprocess, sys, time
R = Path(__file__).resolve().parent; P = R / "proof"; S = R / "source"
CID = "9506d4070613f80295466a10e2961a1ed0a329e3977f51aee6abe15815d690d6"
commit = "3a2a1cbff77ef81be0c55533b10e33deae0da6af"
source = "sha256:9e704446d6f00db52111aca851cf86ffe71d1082f42cf4f7c7427fb150020b05"
d = ["docker","exec",CID]
def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def call(args, cwd=R):return subprocess.check_output(args,cwd=cwd,text=True,timeout=120).strip()
def sha(p):
 with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
def stamp():
 assert call(["git","rev-parse","HEAD"],S)==commit
 actual=call([sys.executable,"scripts/production_score.py","--source-id"],S)
 assert actual==source;return actual
def write(p,d):
 with p.open("x") as f: json.dump(d,f,indent=2); f.write("\n")
before=stamp()
assert json.loads((P/"toolchain-smoke.json").read_bytes())["required_glibc"][-1]=="GLIBC_2.35"
container=json.loads(call(["docker","inspect",CID]))[0]
assert not container["NetworkSettings"]["Networks"] and not container["HostConfig"]["Privileged"]
assert all(not m["RW"] for m in container["Mounts"] if m["Type"]=="bind")
assert len(call(d+["cat","/proc/net/route"]).splitlines())==1
permission = ["docker","exec","--user","65534:65534",CID]
seed=json.loads((P/"seed-hashes.json").read_bytes())
setup = """set -eu
test ! -e /private/followup-arm
mkdir -m 755 /private/followup-arm
chown 65534:65534 /private/followup-arm
cp -a /seed/toolchain /private/followup-arm/toolchain
dest=/private/followup-arm/toolchain/lib/rustlib/aarch64-unknown-linux-gnu
mkdir "$dest"
cp -a /arm-std/. "$dest"
chmod -R a+rX /private/followup-arm/toolchain
"""
call(d+["sh","-ec",setup])
for name,h in seed["compiler_sha256"].items():
 assert call(permission+["sha256sum","/private/followup-arm/toolchain/bin/"+name]).split()[0]==h
for name,h in seed["ruststd_file_sha256"].items():
 assert call(permission+["sha256sum","/private/followup-arm/toolchain/lib/rustlib/aarch64-unknown-linux-gnu/"+name]).split()[0]==h
cmd=permission+["setsid","--wait","sh","-ec",'echo $$ > /private/followup-arm/build.pgid; exec /usr/bin/timeout --signal=TERM --kill-after=30s 55m sh /inputs/followup-arm/cross-build.sh']
t=now(); start=time.monotonic()
cg=Path("/sys/fs/cgroup")
def memory_events():
 return {k:int(v) for k,v in (line.split() for line in (cg/"memory.events").read_text().splitlines())}
initial_events=memory_events()
memory_limit=int((cg/"memory.max").read_text())
memory_soft_limit=memory_limit-2*1024**3
memory_streak=0
guard_reason=None
with (P/"cross-build.log").open("x") as fp,(P/"resources.jsonl").open("x") as samples:
 job=subprocess.Popen(cmd,stdout=fp,stderr=subprocess.STDOUT,cwd=R)
 while job.poll() is None:
  df=call(d+["df","-B1","/private"]).splitlines()[-1].split()
  row=dict(utc=now(),container_tmpfs_free=int(df[3]),overlay_free=shutil.disk_usage(R).free,cgroup_memory_bytes=int((cg/"memory.current").read_text()),cgroup_memory_limit_bytes=memory_limit,memory_events=memory_events())
  samples.write(json.dumps(row)+"\n");samples.flush()
  # Compilation uses only tmpfs. Apply the overlay reserve before exporting executables.
  memory_streak=memory_streak+1 if row["cgroup_memory_bytes"]>=memory_soft_limit else 0
  if row["container_tmpfs_free"]<350*1024**2:
   guard_reason="private tmpfs below 350 MiB"
  elif memory_streak>=3 or row["memory_events"]["oom_kill"]!=initial_events["oom_kill"]:
   guard_reason="aggregate memory exceeded guarded capacity"
  if guard_reason:
   pid=call(d+["cat","/private/followup-arm/build.pgid"])
   assert pid.isdigit() and int(pid)>1
   call(d+["/bin/kill","-TERM","--","-"+pid])
   print("stopped isolated compiler group because reserve was too low:", row, flush=True)
   break
  time.sleep(8)
 status=job.wait()
 if guard_reason and status==0:status=125
elapsed=time.monotonic()-start
data=dict(source_before=before,source_after=stamp(),source_commit=commit,command=cmd,exit_code=status,started_utc=t,finished_utc=now(),elapsed_seconds=round(elapsed,3),builder_image=container["Image"],container_id=CID,builder_user=65534,network="disconnected",fresh_target=True,guard_reason=guard_reason,aggregate_cgroup_memory_max=memory_limit,initial_memory_events=initial_events,final_memory_events=memory_events(),source_inputs_sha256=sha(P/"source-inputs.json"),build_script_sha256=sha(R/"cross-build.sh"),log_sha256=sha(P/"cross-build.log"),resources_sha256=sha(P/"resources.jsonl"))
write(P/"cargo-build-exit.json",data)
if status==0:
 required_free=2*1024**3 + 100*1024**2
 while shutil.disk_usage(R).free<required_free:
  print("waiting for overlay capacity before exporting ARM executables",shutil.disk_usage(R).free,flush=True)
  time.sleep(15)
 bins=R/"arm-bin"; bins.mkdir()
 hashes={}; requirements={}
 sys.path.insert(0,str(S/"scripts"))
 from official_native_release import required_glibc
 for name in ("entangle","entangled"):
  src="/private/followup-arm/target/aarch64-unknown-linux-gnu/release/"+name
  path=bins/name
  with path.open("xb") as f: subprocess.run(d+["cat",src],stdout=f,check=True)
  path.chmod(0o755)
  hashes[name]=sha(path)
  assert hashes[name]==call(d+["sha256sum",src]).split()[0]
  read=call(["readelf","--wide","--file-header","--program-headers","--dynamic","--version-info",str(path)])
  (P/(name+"-elf.txt")).write_text(read+"\n")
  assert "AArch64" in read and "/lib/ld-linux-aarch64.so.1" in read
  maximum=required_glibc(read)
  requirements[name]=".".join(map(str,maximum))
 data.update(executables_sha256=hashes,highest_required_glibc=requirements)
write(P/"arm-build.json",data)
print(json.dumps(data,indent=2))
sys.exit(status)
