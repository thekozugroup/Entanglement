from pathlib import Path
import datetime
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile

repo = Path.cwd()
here = Path(__file__).resolve().parent
commit, source = sys.argv[1:3]
def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()
def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()
def state():
    return [subprocess.check_output(cmd, text=True).strip() for cmd in (['git','rev-parse','HEAD'], ['python3','scripts/production_score.py','--source-id'])]
assert state() == [commit, source]
start = utc()
env = dict(os.environ)
target = Path(env['CARGO_TARGET_DIR'])
steps = []
log = here / 'transition.log'
def execute(argv, *, out=None, verbose=True):
    argv = [str(x) for x in argv]
    proc = subprocess.run(argv, env=env, capture_output=True)
    with log.open('ab') as w:
        w.write(('$ ' + ' '.join(argv) + '\n').encode())
        if verbose:
            w.write(proc.stdout)
        w.write(proc.stderr)
    steps.append({'command':argv, 'exit_code':proc.returncode, 'stdout_sha256':hashlib.sha256(proc.stdout).hexdigest()})
    if out:
        out.write_bytes(proc.stdout)
    proc.check_returncode()
    return proc.stdout
with tempfile.TemporaryDirectory(prefix='ent-identity-test-') as tmp:
    work = Path(tmp)
    for name in ['private','public','sig']:
        shutil.copyfile(Path('/tmp/ent-dalek-vector-old') / name, work/name)
    (work/'challenge').write_bytes(secrets.token_bytes(64))
    execute(['cargo','test','--locked','--offline','-p','entangle-signing','--test','integration'])
    data = execute(['cargo','build','--locked','--offline','-p','entangle-signing','--message-format','json'], verbose=False)
    records = [json.loads(line) for line in data.splitlines()]
    own, = [j for j in records if j.get('target',{}).get('name')=='entangle_signing' and j.get('reason')=='compiler-artifact']
    rlib, = [Path(f) for f in own['filenames'] if f.endswith('.rlib')]
    assert Path(own['manifest_path']).resolve()==repo/'crates/entangle-signing/Cargo.toml'
    execute(['rustc','--edition=2021',here/'transition.rs','--extern',f'entangle_signing={rlib}','-L',f'dependency={target}/debug/deps','-o',work/'verify'])
    execute([work/'verify',work])
    for name, public, signature in [('old','public','challenge.sig'),('fresh','new-public.pem','new-signature')]:
        execute(['openssl','pkeyutl','-verify','-pubin','-inkey',work/public,'-rawin','-in',work/'challenge','-sigfile',work/signature])
    for name in ['public','sig','challenge','challenge.sig','new-public.pem','new-signature']:
        shutil.copyfile(work/name, here/name)
    sources = {f:digest(repo/f) for f in ['Cargo.lock','Cargo.toml','crates/entangle-signing/Cargo.toml','crates/entangle-signing/src/keypair.rs','crates/entangle-signing/tests/integration.rs']}
    binding = {'execution_rlib_sha256':digest(rlib),'old_fixture_private_sha256':digest(work/'private'),'source_files_sha256':sources}
assert state() == [commit, source]
rel_log = str(log.relative_to(repo))
r={'source_commit':commit, 'source_id':source, 'source_before':source, 'source_after':source, 'started_utc':start, 'finished_utc':utc(),'reviewer':'independent QA (/root/independent_qa)','command':['python3',str(Path(__file__).relative_to(repo)),commit,source],'exit_code':0,'log':rel_log,'sha256':digest(log),'binding':binding,'checks':steps,'evidence_sha256':{f:digest(here/f) for f in ['transition.rs','run.py','public','sig','challenge','challenge.sig','new-public.pem','new-signature']},'scope':'Existing deterministic test identity and signature loaded by current project APIs. Independent OpenSSL verification checked both old-identity and new-identity signatures over fresh random bytes. Only public verification material retained.'}
(here/'receipt.json').write_text(json.dumps(r,indent=2)+'\n')
