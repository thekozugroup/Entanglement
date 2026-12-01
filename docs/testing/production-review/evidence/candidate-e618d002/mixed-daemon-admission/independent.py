"""Verify mixed stages, all public signatures, aggregate nonces and counts from saved evidence."""
import hashlib,json,subprocess,tempfile,uuid
from pathlib import Path

base=Path(__file__).resolve().parent
raw=(base/'result.json').read_bytes()
r=json.loads(raw)
assert r['exit_code']==0 and r['source_before']==r['source_after']
assert r['archive_roles']=={'A':'previous','C':'current','W1':'previous','W2':'current'}
assert r['identities']['W1']['executable_sha256']!=r['identities']['W2']['executable_sha256']
assert r['identities']['C']['executable_sha256']==r['coordinator_c_restarted_after_fill']['exe_sha256']
groups={}
for row in r['signed_chunks']:
    groups.setdefault(row['task'],[]).append(row)
with tempfile.TemporaryDirectory() as scratch:
    d=Path(scratch)
    for role in ['W1','W2']:
        public=bytes.fromhex(r['identities'][role]['public_key'])
        (d/role).write_bytes(bytes.fromhex('302a300506032b6570032100')+public)
    for row in r['signed_chunks']:
        sig=bytes.fromhex(row['signature'])
        payload=bytes.fromhex(row['payload'])
        msg=b'entangle/stream/chunk/1\0'+uuid.UUID(row['task']).bytes+row['seq'].to_bytes(8,'big')+row['timestamp_ms'].to_bytes(8,'big')+hashlib.sha256(payload).digest()
        (d/'sig').write_bytes(sig);(d/'msg').write_bytes(msg)
        subprocess.run(['openssl','pkeyutl','-verify','-pubin','-keyform','DER','-inkey',d/row['worker'],'-rawin','-in',d/'msg','-sigfile',d/'sig'],capture_output=True,check=True)
consumed=set()
for stage in r['stages']:
    who=stage.get('executor')
    for role in ['W1','W2']:
        assert stage['after'][role]-stage['before'][role]==int(role==who)
    if who and 'task_ids' in stage:
        task=stage['task_ids'][-1]; assert task not in consumed
        consumed.add(task)
        chunks=groups[task]
        assert [x['seq'] for x in chunks]==list(range(len(chunks)))
        payload=b''.join(bytes.fromhex(row['payload']) for row in chunks)
        assert hashlib.sha256(payload).hexdigest()==stage['expected_output_sha256']
        assert all(row['worker']==who for row in chunks)
assert consumed==groups.keys()
by_stage={row['stage']:row for row in r['stages']}
b,d=r['preferred_and_alternate']
assert all(by_stage[f'hold {i}/32']['executor']==b for i in range(1,33))
assert 'worker busy' in by_stage['saturated only']['error']['message']
assert by_stage['idle only']['executor']==by_stage['saturated and idle both eligible']['executor']==d
assert by_stage['released worker only']['executor']==b
preferred=by_stage['before unload']['executor']
assert by_stage['next independent request after unload']['executor']!=preferred and by_stage['reloaded worker only']['executor']==preferred
with (base/'independent.json').open('x') as f:json.dump(dict(exit_code=0,source_id=r['source_before'],result_sha256=hashlib.sha256(raw).hexdigest(),signed_chunks=len(r['signed_chunks']),streams=len(groups),all_per_worker_deltas_verified=True,saturation_limit=32,preferred=b,alternate=d),f,indent=2)
