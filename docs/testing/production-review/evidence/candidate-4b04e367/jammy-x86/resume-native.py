"""Build/persist exactly one reviewed Jammy archive and remove only this lane's tmpfs tree."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tarfile
import tempfile
import time

parser=argparse.ArgumentParser(description=__doc__)
for name in ("commit","source-id","container"):parser.add_argument("--"+name,required=True)
parser.add_argument("--out",type=Path,required=True)
args=parser.parse_args()
root=Path("/workspace/Entanglement")
suite=Path(__file__).resolve().parent
proof=args.out.resolve()
proof.mkdir(parents=True,exist_ok=True)
seed=Path("/workspace/entangle-jammy-release-mjuyx5hl/fixture")
inputs=Path("/tmp/entangle-jammy-arm64-floor/inputs/native")
inputs.mkdir(exist_ok=True)
container=args.container
docker=["docker","exec","--user","65534:65534",container]
target="x86_64-unknown-linux-gnu"
archive_name=f"entanglement-v0.1.0-{target}.tar.gz"
dest=root/"target/release-candidate"/(args.commit[:12]+"-ubuntu22-x86")
def run(cmd,**kw):
    return subprocess.check_output(list(map(str,cmd)),text=True,cwd=root,timeout=60,**kw).strip()
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def stamp():
    actual=run(["python3","scripts/production_score.py","--source-id"])
    assert run(["git","rev-parse","HEAD"])==args.commit and actual==args.source_id
    return actual
def save(path,x):path.write_text(json.dumps(x,indent=2)+"\n")
before=stamp()
assert not dest.exists() and not (proof/"jammy-linux-archive.json").exists()
cid=run(["docker","inspect",container,"--format","{{.Id}}"])
assert cid==container and re.fullmatch(r"[0-9a-f]{64}",cid)
base_id="sha256:4c738ec33362ed21d54f5e6ca4eadc9f2707fd6516cd7eb5be2a772dfdfaa938"
info=json.loads(run(["docker","inspect",cid]))[0]
assert info["Image"]==base_id and (not info["NetworkSettings"]["Networks"] or set(info["NetworkSettings"]["Networks"])=={"none"})
assert run(docker+["getconf","GNU_LIBC_VERSION"])=="glibc 2.35"
assert run(docker+["sh","-ec","test \"$(wc -l </proc/net/route)\" -eq 1 && printf offline"])=="offline"
for mount in ("/seed","/inputs"):
    assert any(m["Destination"]==mount and not m["RW"] for m in info["Mounts"])
bundle=inputs/"source.bundle"
if not bundle.exists():
  with tempfile.TemporaryDirectory(prefix="entangle-jammy-source-") as tmp:
    objects=Path(tmp)/"objects.git"
    run(["git","clone","--quiet","--shared","--bare","--no-tags",root,objects])
    run(["git","--git-dir",objects,"update-ref","refs/heads/frozen-native",args.commit])
    run(["git","--git-dir",objects,"bundle","create",bundle,"refs/heads/frozen-native"])
    run(["git","bundle","verify",bundle])
assert run(["git","bundle","list-heads",bundle])==args.commit+" refs/heads/frozen-native"
bundle.chmod(0o644)
b3path=Path('/tmp/entangle-release-followup/tools/b3sum').resolve(strict=True)
for src,name in [(b3path,"b3sum"),(suite/"resume-build.sh","resume-build.sh")]:
    target_file=inputs/name;shutil.copyfile(src,target_file);target_file.chmod(0o755)
assert sha(inputs/"resume-build.sh")==sha(suite/"resume-build.sh")
assert all(run(docker+["sha256sum","/inputs/native/"+name]).split()[0]==sha(inputs/name) for name in ("resume-build.sh","b3sum","source.bundle"))
locksha=sha(root/"Cargo.lock")
prior=json.loads((proof/"initial-guard/jammy-build-failure.json").read_text())
assert prior["source_commit"]==args.commit and prior["container"]==cid and prior["source_after"]==before
base=prior["work_path"]
command=[*docker,"setsid","--wait","sh","-c",'echo $$ > "$1"; shift; exec "$@"',"owned-native-process",base+".pid","/usr/bin/timeout","--signal=TERM","--kill-after=30s","50m","/bin/sh","/inputs/native/resume-build.sh",args.commit,args.source_id,locksha,base]
started=now()
rc=None
err=None
fields={"source_commit":args.commit,"source_id":before,"source_before":before,"started_utc":started,
        "container":cid,"base_image_id":base_id,"base_image_digest":"ubuntu@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb",
        "workspace_bundle_sha256":sha(bundle),"command":command,"cargo_command":["cargo","build","--release","--workspace","--bins","--locked","--target",target],
        "build_script_sha256":sha(inputs/"resume-build.sh"),"b3sum_sha256":sha(b3path),"lock_sha256":locksha,
        "toolchain_sha256":{n:sha(seed/"toolchain/bin"/n) for n in ("rustc","cargo")},"network_for_build":info["NetworkSettings"]["Networks"],
        "declared_max_glibc":"2.35","tmpfs":info["HostConfig"]["Tmpfs"],"registry_seed":str(seed),"work_path":base}
fields.update(initial_attempt_receipt_sha256=sha(proof/"initial-guard/jammy-build-failure.json"),resumed_same_source_target=True,
              provenance="The original clean target contained no project binaries. Its interrupted Cargo outputs come exclusively from the exact frozen commit and the same release command.")
save(proof/"resume-start.json",fields)
log=proof/"jammy-resumed-build.log";resources=proof/"resumed-resources.jsonl"
try:
    initial_oom = int(dict(q.split() for q in Path("/sys/fs/cgroup/memory.events").read_text().splitlines())["oom_kill"])
    with log.open("xb") as output,resources.open("x") as activity:
        p=subprocess.Popen(command,cwd=root,stdout=output,stderr=subprocess.STDOUT)
        while p.poll() is None:
            try:p.wait(timeout=20);break
            except subprocess.TimeoutExpired:pass
            df=run(docker+["df","-B1","/private"]).splitlines()[-1].split()
            mem=Path("/sys/fs/cgroup/memory.current").read_text().strip()
            events=Path("/sys/fs/cgroup/memory.events").read_text().strip()
            available=int(re.search(r"^MemAvailable:\s+(\d+) kB",Path("/proc/meminfo").read_text(),re.M)[1])*1024
            mstat=dict(row.split() for row in Path("/sys/fs/cgroup/memory.stat").read_text().splitlines())
            anon_shmem=int(mstat["anon"])+int(mstat["shmem"])
            oom_kill=int(dict(row.split() for row in events.splitlines())["oom_kill"])
            print(json.dumps({"anon_plus_shmem":anon_shmem,"oom_kill":oom_kill,"utc":now(),"tmpfs_used":int(df[2]),"tmpfs_free":int(df[3]),
                              "total_cgroup_memory_bytes":int(mem),"host_available_bytes":available,"memory_events":events}),file=activity,flush=True)
            if int(df[3])<256*1024**2 or available<6*1024**3 or anon_shmem>16*1024**3 or oom_kill>initial_oom:
                # Terminate only the build session bearing this lane's unique marker.
                run(docker+["sh","-ec",'p=$(cat "$1"); test "$p" -gt 1; /bin/kill -TERM -- "-$p"',"owned-native-stop",base+".pid"])
                p.wait(timeout=35)
                raise RuntimeError("bounded native build stopped by resource guard")
        rc=p.returncode
    if rc:raise RuntimeError(f"build/package/floor validation exited {rc}")
    dest.mkdir(parents=True,exist_ok=False)
    for filename in (archive_name,archive_name+".sha256",archive_name+".b3","entangle.readelf.txt","entangled.readelf.txt"):
        is_archive=filename.startswith(archive_name)
        container_file=base+("/archive/" if is_archive else "/")+filename
        target_file=(dest if is_archive else proof)/filename
        with target_file.open("xb") as fp:
            subprocess.run([*docker,"/bin/cat",container_file],stdout=fp,check=True,timeout=90)
        assert sha(target_file)==run(docker+["sha256sum",container_file]).split()[0]
    archive=dest/archive_name
    digest=sha(archive);blake=run([b3path,"--no-names",archive])
    assert (dest/(archive_name+".sha256")).read_text().split()==[digest,archive_name]
    assert (dest/(archive_name+".b3")).read_text().split()==[blake,archive_name]
    checks={}
    with tarfile.open(archive) as t:
        for member in t:
            if member.isfile():
                with t.extractfile(member) as fp:checks[Path(member.name).name]=hashlib.file_digest(fp,"sha256").hexdigest()
    assert set(checks)=={"entangle","entangled","README.md","LICENSE","architecture.md","tutorial.md"}
    abi={}
    for name in ("entangle","entangled"):
        assert checks[name]==run(docker+["sha256sum",base+"/target/"+target+"/release/"+name]).split()[0]
        text=(proof/(name+".readelf.txt")).read_text()
        needs=text.split("Version needs section",1)[1]
        versions=sorted(set(re.findall(r"Name: GLIBC_(\d+(?:\.\d+)+)\b",needs)),key=lambda x:tuple(map(int,x.split("."))))
        assert versions and tuple(map(int,versions[-1].split(".")))<=(2,35)
        assert "Advanced Micro Devices X86-64" in text and "/lib64/ld-linux-x86-64.so.2" in text
        abi[name]={"maximum_required_glibc":versions[-1],"all_required_versions":versions,"readelf_sha256":sha(proof/(name+".readelf.txt"))}
    args_floor=["python3","scripts/official_native_release.py",target,str(archive)]
    with (proof/"official-local.log").open("xb") as fp:subprocess.run(args_floor,cwd=root,stdout=fp,stderr=subprocess.STDOUT,check=True)
    fields.update(name=archive_name,archive_path=str(archive),size=archive.stat().st_size,sha256=digest,blake3=blake,
                  files_sha256=checks,glibc=abi,official_host_gate=args_floor,signing_status="unsigned locally qualified release archive")
except BaseException as exc:
    err=repr(exc);raise
finally:
    fields.update(finished_utc=now(),source_after=stamp(),exit_code=0 if err is None and rc==0 else 1,error=err,
                  build_command_exit=rc,build_log_sha256=sha(log) if log.exists() else None,
                  resource_log_sha256=sha(resources) if resources.exists() else None)
    save(proof/("jammy-linux-archive.json" if fields["exit_code"]==0 else "jammy-resumed-build-failure.json"),fields)
    if fields["exit_code"]==0:
        assert re.fullmatch(r"/private/entangle-native-[0-9a-f]{12}",base)
        # Only this unique scratch path is eligible for cleanup.
        run(docker+["rm","-rf","--",base,base+".pid"])
        assert run(docker+["sh","-c",'test ! -e "$1" && echo reaped',"sh",base])=="reaped"
        save(proof/"native-target-cleanup.json",{"removed_only":base,"container_retained_for_cross":cid,"utc":now()})
