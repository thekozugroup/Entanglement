"""Package the exact frozen AArch64 release, independently verify hashes, required ABI and archive layout."""
from pathlib import Path
import datetime, hashlib, json, os, shutil, subprocess, sys, tarfile

W=Path(__file__).resolve().parent; P=W/"proof"; S=W/"source"; R=Path("/workspace/Entanglement")
C="e618d002f4c9b2cea6ee64d98bd475f14dc23e32"
SRC="sha256:7f3b694d9292a7d47e4ee5f1e3c34356b225ea7019540a8dc0230cc53d4a8317"
T="aarch64-unknown-linux-gnu"
O=R/"target/release-candidate"/(C[:12]+"-ubuntu22-aarch64-independent")

def sha(p):
 with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def call(args,cwd=S,env=None):return subprocess.check_output(args,cwd=cwd,env=env,text=True,stderr=subprocess.STDOUT,timeout=120).strip()
def stamp():
 assert call(["git","rev-parse","HEAD"])==C
 observed=call([sys.executable,"scripts/production_score.py","--source-id"]);assert observed==SRC;return observed

before=stamp()
build=json.loads((P/"arm-build.json").read_text())
assert build["exit_code"]==0 and build["source_commit"]==C and build["source_after"]==before
tool=Path("/tmp/entanglement-release-check.zM5PAQ/usr/bin/b3sum");assert tool.is_file()
env={**os.environ,"PATH":str(tool.parent)+":"+os.environ["PATH"],"PYTHONDONTWRITEBYTECODE":"1"}
epoch=call(["git","show","-s","--format=%ct",C])
package=[sys.executable,"-B","scripts/package-native-release.py","--version","v0.1.0","--target",T,"--bin-dir",str(W/"arm-bin"),"--source-date-epoch",epoch,"--output-dir",str(O)]
log=call(package,env=env)
(P/"packaging.log").write_text(log+"\n")
archive=O/("entanglement-v0.1.0-"+T+".tar.gz")
name=archive.name
official=[sys.executable,"-B","scripts/official_native_release.py",T,str(archive)]
verified=call(official,env=env)
(P/"release-gate.log").write_text(verified+"\n")
root=name.removesuffix(".tar.gz")
expected={"entangle","entangled","README.md","architecture.md","tutorial.md","LICENSE"}
files={}
with tarfile.open(archive,"r:gz") as tf:
 members=tf.getmembers()
 assert members[0].isdir() and members[0].name==root and len(members)==len(expected)+1
 for ent in members[1:]:
  base=Path(ent.name).name;assert ent.name==root+"/"+base and ent.isfile() and base in expected and base not in files
  files[base]=hashlib.file_digest(tf.extractfile(ent),"sha256").hexdigest()
assert set(files)==expected
for b,h in build["executables_sha256"].items(): assert files[b]==h
b3=call([str(tool),"--no-names",str(archive)])
for ext,digest in [("sha256",sha(archive)),("b3",b3)]:assert (O/(name+"."+ext)).read_text()==digest+"  "+name+"\n"
record=dict(source_id=before,source_before=before,source_after=stamp(),source_commit=C,source_date_epoch=int(epoch),name=name,archive_path=str(archive),size=archive.stat().st_size,sha256=sha(archive),archive_sha256=sha(archive),blake3=b3,files_sha256=files,signing_status="unsigned local candidate",target=T,build_command=build["command"],cargo_command=["cargo","build","--message-format=json-render-diagnostics","--release","--workspace","--bins","--locked","--target",T,"--offline"],lock_sha256=sha(S/"Cargo.lock"),build_receipt_sha256=sha(P/"arm-build.json"),toolchain_smoke_sha256=sha(P/"toolchain-smoke.json"),highest_required_glibc=build["highest_required_glibc"],command=package,official_verification_command=official,release_gate_sha256=sha(S/"scripts/official_native_release.py"),packager_sha256=sha(S/"scripts/package-native-release.py"),official_verification_exit_code=0,host="Linux x86_64 with explicit QEMU for target runtime")
for path in [O/"verification.json",P/"arm-archive.json"]:
 with path.open("x") as f:json.dump(record,f,indent=2);f.write("\n")
print("archive",archive,record["sha256"],record["highest_required_glibc"],flush=True)
