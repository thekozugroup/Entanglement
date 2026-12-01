"""Exercise the archive from the Jammy build and compare layout and official qualifications."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def save(p,x):p.write_text(json.dumps(x,indent=2)+"\n")
root=Path("/workspace/Entanglement")
suite=Path(__file__).resolve().parent
parser=argparse.ArgumentParser()
parser.add_argument("--proof",type=Path,required=True)
parser.add_argument("--mode",choices=["paired","matrix","generic"],required=True)
args=parser.parse_args()
proof=args.proof.resolve();r=json.loads((proof/"jammy-linux-archive.json").read_text())
assert r["exit_code"]==0 and sha(Path(r["archive_path"]))==r["sha256"]
def source():
    return subprocess.check_output(["python3","scripts/production_score.py","--source-id"],cwd=root,text=True).strip()
mode=args.mode
out=proof/(mode+"-qualification")
out.mkdir(exist_ok=False)
before=source();assert before==r["source_before"]==r["source_after"]
receipt={"source_before":before,"source_commit":r["source_commit"],"started_utc":now(),"archive_sha256":r["sha256"],"mode":mode,
         "cli_sha256":r["files_sha256"]["entangle"],"daemon_sha256":r["files_sha256"]["entangled"]}
log=out/"run.log"
error=None
try:
    if mode=="paired":
        inputs=Path("/tmp/entangle-jammy-arm64-floor/inputs/native")
        manifest=inputs/"json-pointer"/"entangle.toml";manifest.parent.mkdir(exist_ok=True);manifest.parent.chmod(0o755)
        for src,dest in ((suite/"paired-inside.py",inputs/"paired-inside.py"),(Path(r["archive_path"]),inputs/"tested-archive.tar.gz"),
             (root/"target/catalog-smoke/wasm32-wasip2/release/entangle_json_pointer.wasm",inputs/"json-pointer.wasm"),
             (root/"plugins/json-pointer/entangle.toml",manifest)):
            shutil.copyfile(src,dest);dest.chmod(0o644);assert sha(src)==sha(dest)
        cmd=["docker","exec","--user","65534:65534",r["container"],"/usr/bin/python3","/inputs/native/paired-inside.py",receipt["cli_sha256"],receipt["daemon_sha256"]]
        with log.open("xb") as f:subprocess.run(cmd,check=True,timeout=200,stdout=f,stderr=subprocess.STDOUT)
        answer=json.loads(log.read_text().splitlines()[-1])
        assert answer["invocations_before"]=={"worker":0,"coordinator":0} and answer["invocations_after"]=={"worker":1,"coordinator":0}
        save(out/"paired.json",answer)
    elif mode=="matrix":
        script=root/"docs/testing/production-review/evidence/candidate-f499e3ed/linux-compatibility/userspaces.py"
        target=root/"target/catalog-smoke/wasm32-wasip2/release/entangle_json_pointer.wasm"
        cmd=[sys.executable,str(script),"--repo",str(root),"--out",str(out),"--archive",r["archive_path"],
             "--archive-receipt",str(proof/"jammy-linux-archive.json"),"--wasm",str(target),"--b3sum","/tmp/entangle-release-followup/tools/b3sum",
             "--commit",r["source_commit"],"--source-id",before,"--max-glibc","2.35"]
        with log.open("xb") as f:subprocess.run(cmd,check=True,timeout=240,stdout=f,stderr=subprocess.STDOUT)
        data=json.loads((out/"userspaces.json").read_text())
        receipt["case_outcomes"]={k:v["outcome"] for k,v in data["cases"].items()}
        assert len(data["cases"])==4 and all(v["outcome"]=="signed_guest_passed" for v in data["cases"].values())
    else:
        # A real earlier archive has the correct target/paths/checksums, but needs newer glibc.
        old=json.loads((root/"docs/testing/production-review/evidence/candidate-f499e3ed/linux-archive.json").read_text())
        archive=root/"target/release-candidate/f499e3edf84e"/old["name"]
        assert sha(archive)==old["sha256"]
        sys.path.insert(0,str(root/"scripts"))
        from native_release_layout import verify_archive_layout
        target="x86_64-unknown-linux-gnu"
        verify_archive_layout(archive,target)
        cmd=[sys.executable,"scripts/official_native_release.py",target,str(archive)]
        with log.open("x") as f:
            result=subprocess.run(cmd,cwd=root,capture_output=True,text=True,timeout=60)
            print(result.stdout+result.stderr,file=f)
        assert result.returncode!=0 and "GLIBC_2.39" in result.stderr and "2.35" in result.stderr
        receipt.update(negative_control={"archive_sha256":old["sha256"],"source_commit":old["source_commit"],
                       "generic_layout":"accepted","official_gate_exit":result.returncode,"official_diagnostic":result.stderr.strip()})
    receipt["command"]=cmd
except BaseException as e:error=repr(e);raise
finally:
    receipt.update(source_after=source(),finished_utc=now(),exit_code=0 if error is None else 1,error=error,
                   log=str(log.relative_to(root)) if log.is_relative_to(root) else str(log),sha256=sha(log) if log.exists() else None)
    save(out/"receipt.json",receipt);assert receipt["source_after"]==before
