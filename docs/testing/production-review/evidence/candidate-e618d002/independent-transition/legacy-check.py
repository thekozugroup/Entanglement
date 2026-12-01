from pathlib import Path
import datetime, hashlib, json, os, subprocess, tempfile
repo=Path.cwd()
base=Path(__file__).resolve().parent
def utc(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def hashfile(f): return hashlib.sha256(f.read_bytes()).hexdigest()
def state(): return [subprocess.check_output(cmd,text=True).strip() for cmd in (['git','rev-parse','HEAD'],['python3','scripts/production_score.py','--source-id'])]
commit='e618d002f4c9b2cea6ee64d98bd475f14dc23e32'
source='sha256:7f3b694d9292a7d47e4ee5f1e3c34356b225ea7019540a8dc0230cc53d4a8317'
assert state()==[commit,source]
first=json.loads((base/'receipt.json').read_bytes());assert first['source_commit']==commit and first['exit_code']==0
start=utc(); deps=Path(os.environ['CARGO_TARGET_DIR'])/'debug/deps'
old_hash='670f19e1eaee79012aa11ed96c2107d2892f3680028318487f52ceac37580277'
old,=[p for p in deps.glob('libed25519_dalek-*.rlib') if hashfile(p)==old_hash]
dep=old.with_name(old.name.removeprefix('lib').removesuffix('.rlib')+'.d')
assert 'ed25519-dalek-2.2.0/src/lib.rs' in dep.read_text()
log=base/'legacy-check.log'
steps=[]
def run(args, echo=True):
    cmd=list(map(str,args));result=subprocess.run(cmd,capture_output=True)
    with log.open('ab') as f:
        f.write(('$ '+' '.join(cmd)+'\n').encode());f.write(result.stderr)
        if echo: f.write(result.stdout)
    steps.append({'command':cmd,'exit_code':result.returncode})
    result.check_returncode()
    return result.stdout
with tempfile.TemporaryDirectory() as tmp:
    tmp=Path(tmp)
    run(['rustc','--edition=2021',base/'legacy-verify.rs','--extern',f'ed25519_dalek={old}','-L',f'dependency={deps}','-o',tmp/'old'])
    run([tmp/'old',base])
    packed=run(['cargo','build','--locked','--offline','-p','entangle-oci','-p','entangle-signing','--message-format','json'],echo=False)
    libs={}
    for line in packed.splitlines():
        item=json.loads(line)
        if item.get('reason')=='compiler-artifact' and item['target']['name'] in ('entangle_signing','entangle_oci'):
            name=item['target']['name'];assert Path(item['manifest_path']).resolve()==repo/'crates'/name.replace('_','-')/'Cargo.toml'
            libs[name]=next(Path(p) for p in item['filenames'] if p.endswith('.rlib'))
    assert len(libs)==2
    args=[]
    for name,p in libs.items():args.extend(['--extern',f'{name}={p}'])
    run(['rustc','--edition=2021',base/'verify-stored-package.rs',*args,'-L',f'dependency={deps}','-o',tmp/'verify-package'])
    run([tmp/'verify-package'])
assert state()==[commit,source]
fixture=repo/'docs/testing/production-review/evidence/candidate-42bb9a33/package-operator/published-fixture'
r=dict(source_commit=commit,source_id=source,source_before=source,source_after=source,started_utc=start,finished_utc=utc(),exit_code=0,command=['python3',str(Path(__file__).relative_to(repo))],reviewer='independent QA (/root/independent_qa)',log=str(log.relative_to(repo)),sha256=hashfile(log),steps=steps,legacy_dalek_rlib_sha256=old_hash,legacy_dalek_dependency_record_sha256=hashfile(dep),executed_rlib_sha256={name:hashfile(p) for name,p in libs.items()},transition_receipt_sha256=hashfile(base/'receipt.json'),verifier_sha256={n:hashfile(base/n) for n in ['legacy-check.py','legacy-verify.rs','verify-stored-package.rs']},input_fixture_sha256={p.name:hashfile(p) for p in fixture.iterdir() if p.is_file()},scope='Old Ed25519 verifier checks two new signatures. Current project package verifier checks the known historical signed platform fixture as input.')
(base/'legacy-check-receipt.json').write_text(json.dumps(r,indent=2)+'\n')
