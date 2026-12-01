"""Independently replay archived signature transcripts through OpenSSL."""
import datetime
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

root = Path.cwd()
base = Path(__file__).resolve().parent
raw = base / 'result.json'
h = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
utc = lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
started = utc()
data = json.loads(raw.read_bytes())
commit = subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
source = subprocess.check_output(['python3','scripts/production_score.py','--source-id'],text=True).strip()
assert data['source_before'] == data['source_after'] == {'commit':commit,'source_id':source}
assert data['exit_code']==0
stages=data['stages']
assert [stage['state'] for stage in stages] == ['both-previous','mixed','both-patched']
b3sum = shutil.which('b3sum') or '/tmp/entanglement-release-check.zM5PAQ/usr/bin/b3sum'
seen_tasks=set()
verified=0
mutated=0
with tempfile.TemporaryDirectory() as work:
    tmp=Path(work)
    for stage, labels in zip(stages,[('A','A'),('A','B'),('B','B')]):
        assert len(stage['streams'])==len(stage['dispatches'])==2
        for name, label in zip(['west','east'], labels):
            n=stage['nodes'][name]
            assert n['persisted_state_equal'] and n['daemon_sha256']==data['archives'][label]['elf']['entangled']['sha256']
        for dispatch,name in zip(stage['dispatches'],['east','west']):
            assert dispatch['chosen_peer']==stage['nodes'][name]['peer']
            assert dispatch['worker_wasm_completions_after']==dispatch['worker_wasm_completions_before']+1
        for record,name in zip(stage['streams'],['east','west']):
            assert len(record['chunks'])==3 and record['executor']==stage['nodes'][name]['peer']
            pub=bytes.fromhex(record['worker_public_key_hex'])
            assert len(pub)==32
            assert subprocess.check_output([b3sum],input=pub).decode().split()[0][:32]==record['executor']
            (tmp/'key.der').write_bytes(bytes.fromhex('302a300506032b6570032100')+pub)
            task=uuid.UUID(record['task_id'])
            assert task not in seen_tasks
            seen_tasks.add(task)
            for seq,chunk in enumerate(record['chunks']):
                assert seq==chunk['seq']
                message=b'entangle/stream/chunk/1\0'+task.bytes+seq.to_bytes(8,'big')+chunk['timestamp_ms'].to_bytes(8,'big')+hashlib.sha256(chunk['payload'].encode()).digest()
                (tmp/'sig').write_bytes(bytes.fromhex(chunk['signature_hex']))
                cmd=['openssl','pkeyutl','-verify','-pubin','-keyform','DER','-inkey',str(tmp/'key.der'),'-rawin','-in',str(tmp/'msg'),'-sigfile',str(tmp/'sig')]
                (tmp/'msg').write_bytes(message)
                assert subprocess.run(cmd,capture_output=True).returncode==0
                verified+=1
                (tmp/'msg').write_bytes(message[:-1]+bytes([message[-1]^1]))
                assert subprocess.run(cmd,capture_output=True).returncode==1
                mutated+=1
assert len(data['after_revocation'])==2
for refusal in data['after_revocation']:
    assert refusal['worker_wasm_completions_after']==refusal['worker_wasm_completions_before']
    assert 'rpc_error' in refusal
assert verified==mutated==18 and len(seen_tasks)==6
assert source==subprocess.check_output(['python3','scripts/production_score.py','--source-id'],text=True).strip()
log=base/'independent-check.log'
log.write_text(f'OpenSSL verified {verified} of {verified} public stream signatures across {len(seen_tasks)} unique task IDs. All {mutated} modified messages were rejected. Process executables matched the recorded archive pair at each stage.\n')
receipt=dict(source_commit=commit,source_before=source,source_after=source,source_id=source,started_utc=started,finished_utc=utc(),exit_code=0,reviewer='independent QA (/root/independent_qa)',command=['python3',str(Path(__file__).relative_to(root))],openssl=subprocess.check_output(['openssl','version'],text=True).strip(),raw_sha256=h(raw),verifier_sha256=h(Path(__file__)),log=str(log.relative_to(root)),sha256=h(log),verified_chunks=verified,modified_messages_rejected=mutated,streams=len(seen_tasks))
(base/'independent-check-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
