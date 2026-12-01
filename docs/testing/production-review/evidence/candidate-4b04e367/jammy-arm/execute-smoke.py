"""Verify the cross compiler against two independent Jammy systems using an explicit QEMU process."""
from pathlib import Path
import hashlib
import json
import os
import re
import subprocess
import sys
import datetime

root = Path(__file__).resolve().parent
proof = root / "proof"
container = "9506d4070613f80295466a10e2961a1ed0a329e3977f51aee6abe15815d690d6"
image = "ubuntu@sha256:2926e8e6ef0b816e19849e33ccc728c72b921a428286e6595d52fa92c5716626"
emulator = "/workspace/entangle-mix-296b.3eCSwyYF/emulator/qemu-aarch64"
def sha(path):
    with path.open("rb") as f: return hashlib.file_digest(f, "sha256").hexdigest()
def call(cmd):
    return subprocess.check_output([str(item) for item in cmd], cwd=root, stderr=subprocess.STDOUT, text=True, timeout=45)
def write(path, string):
    with path.open("x") as f: f.write(string)
info=json.loads(call(["docker","inspect",container]))[0]
assert not info["NetworkSettings"]["Networks"] and not info["HostConfig"]["Privileged"]
assert all(not m["RW"] for m in info["Mounts"] if m["Type"]=="bind")
assert len(call(["docker","exec",container,"cat","/proc/net/route"]).splitlines())==1
raw = ["docker","exec", "--user","65534:65534",container]
binary = proof/"arm-abi-smoke"
cmd=raw+["aarch64-linux-gnu-gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pie","-fPIE","-o","/private/arm-abi-smoke","/inputs/arm-abi-smoke.c"]
compile_out=call(cmd)
with binary.open("xb") as f:
    subprocess.run(raw+["cat","/private/arm-abi-smoke"],cwd=root,stdout=f,check=True)
binary.chmod(0o755)
read = call(["readelf","-h","-l","-W","--version-info",binary])
write(proof/"arm-elf-readelf.txt",read)
versions=sorted(set(re.findall(r'Name: (GLIBC_[0-9.]+)',read)), key=lambda s:tuple(map(int,s.removeprefix("GLIBC_").split("."))))
assert versions[-1]=="GLIBC_2.35" and "AArch64" in read and "/lib/ld-linux-aarch64.so.1" in read and "Version needs section" in read
assert call(raw+["sha256sum","/private/arm-abi-smoke"]).split()[0]==sha(binary)
run=["docker","run","--rm","--pull=never","--platform=linux/arm64","--network=none","--read-only","--cap-drop=ALL","--security-opt","no-new-privileges","--user","65534:65534","--mount",f"type=bind,src={emulator},dst=/qemu-aarch64,readonly","--mount",f"type=bind,src={binary},dst=/smoke,readonly","--entrypoint","/qemu-aarch64",image,"-L","/","/smoke"]
output=call(run)
assert set(output.splitlines())=={'isa=aarch64 glibc=2.35','ID=ubuntu','VERSION_ID="22.04"'},output
target=json.loads(call(["docker","image","inspect",image]))[0]
assert target["Architecture"]=="arm64"
write(proof/"arm-userland-output.txt",output)
data=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), host=os.uname().machine, physical_linux_hosts=1, compile_command=cmd,compiler_output=compile_out,compile_container=container,compile_image=info["Image"],target_image=target["Id"],target_manifest=image,disconnected=True, source_sha256=sha(root/"inputs"/"arm-abi-smoke.c"),binary_sha256=sha(binary),required_glibc=versions,readelf_sha256=sha(proof/"arm-elf-readelf.txt"),qemu_sha256=sha(Path(emulator)),smoke_command=run,output=output,smoke_kind="local C ARM64 ISA under explicit QEMU and a genuine Ubuntu 22.04 ARM64 image",rust_release_build=False, toolchain_inventory_sha256=sha(proof/"toolchain.txt"),seed_inventory_sha256=sha(proof/"seed-hashes.json"),provision_log_sha256=sha(proof/"provision.log"))
write(proof/"toolchain-smoke.json",json.dumps(data,indent=2)+"\n")
print(output,sha(binary),versions,sep="\n")
