"""Execute the preregistered clean build and compare its five outputs."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import re
import subprocess
import tarfile
import time

out = Path(__file__).resolve().parent
suite = out.parent
root = Path('/workspace/Entanglement')
plan = json.loads((out/'plan.json').read_text())
primary = json.loads((suite/'jammy-linux-archive.json').read_text())
commit = plan['source_commit']
base = plan['work_path']
cid = plan['container']
assert re.fullmatch(r'/private/entangle-native-[0-9a-f]{12}', base)
ex = ['docker', 'exec', '--user', '65534:65534', cid]
command = primary['command']

def run(*cmd):
    return subprocess.check_output(cmd, text=True, cwd=root, timeout=60).strip()

def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def utc():
    return datetime.now(timezone.utc).isoformat()

def save(path, data):
    with path.open('x') as f:
        f.write(json.dumps(data, indent=2)+'\n')

def stamp():
    value = run('python3', 'scripts/production_score.py', '--source-id')
    assert run('git','rev-parse','HEAD') == commit and value == plan['source_id']
    return value

def guard():
    disk = run(*ex, 'df','-B1','/private').splitlines()[-1].split()
    mstat = dict(line.split() for line in Path('/sys/fs/cgroup/memory.stat').read_text().splitlines())
    events = dict(line.split() for line in Path('/sys/fs/cgroup/memory.events').read_text().splitlines())
    available = int(re.search(r'^MemAvailable:\s+(\d+) kB',Path('/proc/meminfo').read_text(),re.M)[1])*1024
    return dict(utc=utc(), tmpfs_free=int(disk[3]), tmpfs_used=int(disk[2]), anon_plus_shmem=int(mstat['anon'])+int(mstat['shmem']), oom_kill=int(events['oom_kill']),host_available_bytes=available)

def equal_streams(left,right):
    while True:
        part = left.read(1048576)
        if part != right.read(1048576):
            return False
        if not part:
            return True

def calc_archive(old, new):
    result={}
    with tarfile.open(old) as a, tarfile.open(new) as b:
        for binary in ('entangle','entangled'):
            member = old.name.removesuffix('.tar.gz')+'/'+binary
            with a.extractfile(member) as left,b.extractfile(member) as right:
                same=equal_streams(left,right)
            with b.extractfile(member) as f:
                digest=hashlib.file_digest(f,'sha256').hexdigest()
            result[binary]=dict(byte_equal=same,primary_sha256=primary['files_sha256'][binary],secondary_sha256=digest)
    for ext in ('','.sha256','.b3'):
        left=old.with_name(old.name+ext)
        right=new.with_name(new.name+ext)
        with left.open('rb') as a,right.open('rb') as b:
            same=equal_streams(a,b)
        result[ext or 'archive']=dict(byte_equal=same,primary_sha256=sha(left),secondary_sha256=sha(right))
    return result

before = stamp()
assert primary['exit_code']==0 and all(primary[k]==plan[k] for k in ('source_commit','source_id','base_image_id','workspace_bundle_sha256','build_script_sha256','lock_sha256','toolchain_sha256','registry_manifest_sha256','container','work_path','cargo_command'))
assert command[:len(ex)] == ex and command[-4:] == [commit,before,sha(root/'Cargo.lock'),base]
assert run('docker','inspect',cid,'--format','{{.Image}}') == plan['base_image_id']
assert run(*ex, 'getconf','GNU_LIBC_VERSION') == 'glibc 2.35'
assert run(*ex, 'id','-u') == '65534'
for name,expected in {'/inputs/58e8db17-x86/source.bundle':plan['workspace_bundle_sha256'],'/inputs/58e8db17-x86/build.sh':plan['build_script_sha256'],'/inputs/58e8db17-x86/b3sum':primary['b3sum_sha256'],**{'/seed/toolchain/bin/'+n:h for n,h in plan['toolchain_sha256'].items()}}.items():
    assert run(*ex,'sha256sum',name).split()[0]==expected
src=Path('/workspace/entangle-dalek-offline-registry/manifest.json')
assert sha(src)==plan['registry_manifest_sha256']
hashes=json.loads(src.read_text())['registry_files_sha256']
seed=Path('/tmp/entangle-jammy-arm64-floor/inputs/followup-registry')
assert all(sha(seed/name)==h for name,h in hashes.items())
assert all(subprocess.run([*ex,'test','!','-e',p],check=True).returncode==0 for p in (base,base+'.pid'))
prior=Path(primary['archive_path'])
assert sha(prior)==primary['sha256']
dest=root/plan['secondary_archive_directory']
dest.mkdir(exist_ok=False)
new=dest/prior.name
record=dict(source_commit=commit,source_before=before,started_utc=utc(),plan_sha256=sha(out/'plan.json'),primary_receipt_sha256=sha(suite/'jammy-linux-archive.json'),primary_archive_sha256=sha(prior),empty_work_path_before=True,empty_pid_marker_before=True,registry_files_verified=len(hashes),command=command,container=cid,secondary_archive_path=str(new),independent_compilation_same_physical_host=True)
save(out/'start.json',record)
try:
    first=guard()
    with (out/'cargo.log').open('xb') as log,(out/'resources.jsonl').open('x') as metrics:
        proc=subprocess.Popen(command,stdout=log,stderr=subprocess.STDOUT,cwd=root)
        while True:
            try:
                proc.wait(timeout=20)
                break
            except subprocess.TimeoutExpired:
                row=guard()
                print(json.dumps(row),file=metrics,flush=True)
                if row['oom_kill']>first['oom_kill'] or row['anon_plus_shmem']>16*1024**3 or row['host_available_bytes']<6*1024**3 or row['tmpfs_free']<256*1024**2:
                    run(*ex,'sh','-ec','p=$(cat "$1"); test "$p" -gt 1; /bin/kill -TERM -- "-$p"','stop-owned-process',base+'.pid')
                    proc.wait(timeout=35)
                    raise RuntimeError('resource guard')
    record['build_exit']=proc.returncode
    assert proc.returncode==0
    for ext in ('','.sha256','.b3'):
        host=dest/(new.name+ext)
        guest=base+'/archive/'+new.name+ext
        with host.open('xb') as f:
            subprocess.run([*ex,'cat',guest],check=True,stdout=f)
        assert sha(host)==run(*ex,'sha256sum',guest).split()[0]
    record['comparisons']=calc_archive(prior,new)
    record['secondary_sha256']=sha(new)
    record['secondary_blake3']=run('/tmp/entangle-release-followup/tools/b3sum','--no-names',new)
    assert (dest/(new.name+'.sha256')).read_text()==f"{record['secondary_sha256']}  {new.name}\n"
    assert (dest/(new.name+'.b3')).read_text()==f"{record['secondary_blake3']}  {new.name}\n"
    subprocess.run(['python3','scripts/official_native_release.py','x86_64-unknown-linux-gnu',new],cwd=root,check=True)
    record['all_equal']=all(r['byte_equal'] for r in record['comparisons'].values()) and record['secondary_blake3']==primary['blake3']
    assert record['all_equal']
    cargo_entangle=dest/'cargo-entangle'
    with cargo_entangle.open('xb') as f:
        subprocess.run([*ex,'cat',base+'/target/x86_64-unknown-linux-gnu/release/cargo-entangle'],stdout=f,check=True)
    cargo_entangle.chmod(0o755)
    primary_build_log=(suite/'jammy-build.log').read_text()
    logged=re.search(r'^([a-f0-9]{64})  '+re.escape(base)+r'/target/x86_64-unknown-linux-gnu/release/cargo-entangle$',primary_build_log,re.M)
    assert logged
    record['cargo_entangle']={'primary_sha256':logged[1],'secondary_sha256':sha(cargo_entangle),'retained_path':str(cargo_entangle)}
    record['exit_code']=0
except BaseException as exc:
    record.update(exit_code=1,error=repr(exc))
    raise
finally:
    record.update(source_after=stamp(),finished_utc=utc(),build_log_sha256=sha(out/'cargo.log'))
    save(out/'result.json',record)
if record['exit_code']==0:
    run(*ex,'rm','-rf','--',base,base+'.pid')
    assert run(*ex,'sh','-ec','test ! -e "$1" && test ! -e "$1.pid" && echo clean','sh',base)=='clean'
