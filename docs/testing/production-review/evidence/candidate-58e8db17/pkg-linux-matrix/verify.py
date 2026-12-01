"""Verify a single frozen Jammy packager in two rootless offline Linux userspaces."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import tomllib

out=Path(__file__).resolve().parent
root=Path('/workspace/Entanglement')
commit='58e8db1786fc24ddf44a1b5573f2df00f7d3956b'
source='sha256:8bce29798d39c26fac3b685b417601e0cfc9c97fbe3f87d31a57b6bf5af63479'
key=Path('/workspace/entangle-package-seed.2uvRiy/public-repro-fixture-seed.pem')
seed=Path('/workspace/entangle-jammy-release-mjuyx5hl/fixture')
inputs=Path('/tmp/entangle-jammy-arm64-floor/inputs')
native=inputs/'58e8db17-x86'
target=root/'target/release-candidate/58e8db1786fc-package-matrix'
jammy='entangle-arm64-jammy-floor'
noble='entangle-package-noble-58e8db17'
images={'22.04':'ubuntu@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb','24.04':'ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b'}
def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def get(*cmd):
    return subprocess.check_output(cmd,cwd=root,text=True).strip()
def utc(): return datetime.now(timezone.utc).isoformat()
def stamp():
    assert get('git','rev-parse','HEAD')==commit
    assert get('python3','scripts/production_score.py','--source-id')==source
    return source
def prepare_noble():
    with (out/'noble-provision.log').open('x') as log:
        cmd=['docker','create','--name',noble,'--network','bridge','--security-opt','no-new-privileges','--platform','linux/amd64','--mount',f'type=bind,src={seed},dst=/seed,readonly','--mount',f'type=bind,src={native},dst=/inputs/58e8db17-x86,readonly','--tmpfs','/private:rw,nosuid,nodev,exec,size=1500m,mode=1777',images['24.04'],'sleep','infinity']
        subprocess.run(cmd,check=True,stdout=log)
        subprocess.run(['docker','start',noble],check=True,stdout=log)
        subprocess.run(['docker','exec',noble,'sh','-ec','apt-get -o Acquire::Retries=1 update && DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends -y git gcc libc6-dev'],stdout=log,stderr=subprocess.STDOUT,timeout=240,check=True)
        subprocess.run(['docker','network','disconnect','bridge',noble],check=True,stdout=log)
def run_case(version,container,record):
    ex=['docker','exec','--user','65534:65534',container]
    work='/private/hello-world-'+secrets.token_hex(6)
    info=json.loads(get('docker','inspect',container))[0]
    assert info['Image']==get('docker','image','inspect',images[version],'--format','{{.Id}}')
    assert not info['NetworkSettings']['Networks'] or set(info['NetworkSettings']['Networks'])=={'none'}
    assert all(not m['RW'] for m in info['Mounts'] if m['Destination']=='/seed' or m['Destination'].startswith('/inputs'))
    assert get(*ex,'sha256sum','/inputs/58e8db17-x86/cargo-entangle').split()[0]==record['packager_sha256']
    archive=target/version/'hello-world.tar.zst'
    archive.parent.mkdir(parents=True)
    log=out/f'ubuntu-{version}-build.log'
    cmd=[*ex,'sh','/inputs/58e8db17-x86/run-package.sh',version,work,commit]
    with log.open('xb') as f: subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,check=True,timeout=400)
    assert 'Compiling entangle-hello-world' in log.read_text()
    for ext in ('','.sig'):
        path=archive.with_name(archive.name+ext)
        with path.open('xb') as f:subprocess.run([*ex,'cat',work+'/hello-world.tar.zst'+ext],check=True,stdout=f)
        assert sha(path)==get(*ex,'sha256sum',work+'/hello-world.tar.zst'+ext).split()[0]
    names=get('tar','--zstd','-tf',archive).splitlines()
    assert names==['entangle.toml','plugin.wasm','plugin.wasm.sig','rebuild.json']
    members={n:subprocess.check_output(['tar','--zstd','-xOf',archive,n]) for n in names}
    assert members['plugin.wasm'].startswith(b'\x00asm\x0d\x00\x01\x00')
    provenance=json.loads(members['rebuild.json'])
    assert provenance['source_commit']==commit and provenance['rust_toolchain']=='1.91.1'
    assert provenance['project']=='examples/hello-world' and provenance['lock_sha256']==record['guest_lock_sha256']
    assert provenance['source_date_epoch']==int(get('git','show','-s','--format=%ct',commit))
    assert provenance['source_url']=='https://github.com/thekozugroup/Entanglement.git'
    with tempfile.TemporaryDirectory() as temp:
        digest=Path(temp)/'archive.sha256';digest.write_bytes(bytes.fromhex(sha(archive)))
        pub=Path(temp)/'fixture.pub'
        subprocess.run(['openssl','pkey','-in',key,'-pubout','-out',pub],check=True)
        subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey',pub,'-rawin','-in',digest,'-sigfile',str(archive)+'.sig'],check=True)
    report=dict(container_id=info['Id'],image=images[version],image_id=info['Image'],network=info['NetworkSettings']['Networks'],command=cmd,exit_code=0,archive_sha256=sha(archive),detached_signature_sha256=sha(Path(str(archive)+'.sig')),provenance=provenance,log_sha256=sha(log),signed_archive_verified=True,work=work,members_sha256={k:hashlib.sha256(v).hexdigest() for k,v in members.items()})
    subprocess.run([*ex,'rm','-rf','--',work],check=True)
    return archive,report

def main():
    record=dict(source_commit=commit,source_before=stamp(),started_at_utc=utc(),distros={},scope='Same native Linux x86_64 host. One verified candidate Jammy cargo-entangle executable, two independent clean WASI guest compilations and package executions; macOS unavailable.')
    try:
        cold=out.parent/'jammy-x86/independent-rebuild/result.json'
        rb=json.loads(cold.read_text())
        assert rb['exit_code']==0 and rb['source_after']==source
        binary=Path(rb['cargo_entangle']['retained_path'])
        assert sha(binary)==rb['cargo_entangle']['primary_sha256']==rb['cargo_entangle']['secondary_sha256']
        for path,name,mode in [(binary,'cargo-entangle',0o755),(key,key.name,0o644),(out/'run-in-container.sh','run-package.sh',0o644)]:
            shutil.copyfile(path,native/name); (native/name).chmod(mode); assert sha(path)==sha(native/name)
        lock=root/'examples/hello-world/Cargo.lock'
        packages=[p for p in tomllib.loads(lock.read_text())['package'] if 'source' in p]
        for pkg in packages:
            name=pkg['name']+'-'+pkg['version']+'.crate'
            assert sha(seed/'registry/cache/index.crates.io-1949cf8c6b5b557f'/name)==pkg['checksum']
        record.update(source_id=source,packager_sha256=sha(binary),packager_rebuild_receipt_sha256=sha(cold),fixture_key_file_sha256=sha(key),guest_lock_sha256=sha(lock),verified_locked_guest_crates=len(packages),toolchain_sha256={n:sha(seed/'toolchain/bin'/n) for n in ('cargo','rustc')},wasip2_std_sha256={str(p.relative_to(seed/'toolchain/lib/rustlib/wasm32-wasip2')):sha(p) for p in sorted((seed/'toolchain/lib/rustlib/wasm32-wasip2').rglob('*')) if p.is_file()},source_bundle_sha256=sha(native/'source.bundle'),docker_security=json.loads(get('docker','info','--format','{{json .SecurityOptions}}')))
        assert 'name=rootless' in record['docker_security']
        if not (out/'noble-provision.log').exists():prepare_noble()
        artifacts=[]
        for version,container in [('22.04',jammy),('24.04',noble)]:
            file,record['distros'][version]=run_case(version,container,record)
            artifacts.append(file)
        a,b=artifacts
        record['archive_bytes_match']=a.read_bytes()==b.read_bytes()
        record['detached_signature_bytes_match']=Path(str(a)+'.sig').read_bytes()==Path(str(b)+'.sig').read_bytes()
        record['archive_digests_match']=sha(a)==sha(b)
        assert record['archive_bytes_match'] and record['detached_signature_bytes_match']
        record['exit_code']=0
    except BaseException as error:
        record.update(exit_code=1,error=repr(error))
        raise
    finally:
        record.update(finished_at_utc=utc(),source_after=stamp())
        if record['exit_code']==0:
            log=out/'linux-matrix.log'
            with log.open('x') as f:
                for version,case in record['distros'].items():
                    print('Ubuntu',version,'image',case['image_id'],'artifact',case['archive_sha256'],'package signature',case['detached_signature_sha256'],file=f)
                print('Package and signature bytes match exactly. Source',commit,source,file=f)
            record.update(path=str(log.relative_to(root)),sha256=sha(log),source_matches=record['source_before']==record['source_after'],macos_observed=False,fixture_public_ed25519_hex=subprocess.check_output(['openssl','pkey','-in',key,'-pubout','-outform','DER'])[-32:].hex())
        p=out/('linux-matrix.json' if record['exit_code']==0 else 'failed-'+secrets.token_hex(3)+'.json')
        with p.open('x') as f:f.write(json.dumps(record,indent=2)+'\n')
    subprocess.run(['docker','rm','-f',noble],check=True)

if __name__=='__main__':main()
