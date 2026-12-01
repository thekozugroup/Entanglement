#!/usr/bin/env python3
"""Four-process acceptance using ordinary trusted UDS RPC and scheduler QUIC."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import importlib.util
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
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def digest(path):
    with path.open('rb') as data:
        return hashlib.file_digest(data, 'sha256').hexdigest()


def utc():
    return datetime.now(timezone.utc).isoformat()


def require(cond, message):
    if not cond:
        raise RuntimeError(message)


def run_acceptance(args, output):
    root = args.repo.resolve()
    helper = root / 'docs/testing/production-review/evidence/candidate-3a2a1cbf/auth-live.py'
    spec = importlib.util.spec_from_file_location('review_nodes', helper)
    helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helpers)
    helpers.REPO = root
    manifest = json.loads(args.manifest.read_bytes())
    require(manifest['source_commit'] == args.commit and manifest['source_id'] == manifest['source_after'] == args.source, 'manifest identity mismatch')
    require(manifest['name'] == args.archive.name and digest(args.archive) == manifest['sha256'], 'archive checksum mismatch')
    def verify_source():
        head = subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
        source = subprocess.check_output(['python3','scripts/production_score.py','--source-id'],cwd=root,text=True).strip()
        require((head,source)==(args.commit,args.source), 'candidate source drift')
        return source
    output.update(source_before=verify_source(), source_commit=args.commit, archive_sha256=manifest['sha256'], manifest_sha256=digest(args.manifest), helper_sha256=digest(helper), driver_sha256=digest(Path(__file__)), stages=[])
    with tempfile.TemporaryDirectory(prefix='ent-normal-',dir='/tmp') as td, ExitStack() as stack:
        base = Path(td)
        bindir = base/'bin'
        bindir.mkdir()
        with tarfile.open(args.archive) as tar:
            for name in ('entangled','entangle'):
                entries = [m for m in tar.getmembers() if m.isfile() and Path(m.name).name == name]
                require(len(entries)==1, 'archive binary count')
                path = bindir/name
                with tar.extractfile(entries[0]) as src, path.open('xb') as dest:
                    shutil.copyfileobj(src,dest)
                path.chmod(0o755)
                require(digest(path)==manifest['files_sha256'][name], 'binary checksum mismatch')
        previous=json.loads(args.previous_manifest.read_bytes())
        require(previous['source_commit']=='58e8db1786fc24ddf44a1b5573f2df00f7d3956b' and previous['source_id']==previous['source_after']=='sha256:8bce29798d39c26fac3b685b417601e0cfc9c97fbe3f87d31a57b6bf5af63479', 'wrong previous release')
        require(previous['name']==args.previous_archive.name and digest(args.previous_archive)==previous['sha256'], 'previous archive checksum mismatch')
        oldbin=base/'previous'
        oldbin.mkdir()
        with tarfile.open(args.previous_archive) as archive:
            for name in ('entangle','entangled'):
                member,=[m for m in archive.getmembers() if m.isfile() and Path(m.name).name==name]
                executable=oldbin/name
                with archive.extractfile(member) as src, executable.open('xb') as dst:
                    shutil.copyfileobj(src,dst)
                require(digest(executable)==previous['files_sha256'][name], 'old executable checksum mismatch')
                executable.chmod(0o755)
        output['archive_roles']={'A':'previous','C':'current','W1':'previous','W2':'current'}
        output['previous_inputs']={'archive_sha256':previous['sha256'],'manifest_sha256':digest(args.previous_manifest),'commit':previous['source_commit'],'source':previous['source_id']}
        a,c,w1,w2 = nodes = [helpers.Node(oldbin if n in ('A','W1') else bindir,base,n) for n in ('A','C','W1','W2')]
        for n in nodes:
            stack.callback(n.stop)
        workers=[w1,w2]
        plugin=w1.package('hello-world','hello-pong.wasm')
        package=w1.home/'hello-world'
        w2.cli('keyring','add',w1.public,'--name','disposable fixture publisher')
        w2.packages.append(str(package))
        output['plugin_id']=plugin
        output['wasm_sha256']=digest(package/'plugin.wasm')
        for coordinator in (a,c):
            for worker in workers:
                coordinator.pair(worker)
                worker.pair(coordinator)
            coordinator.configure(workers)
        for worker in workers:
            worker.configure([a,c])
        for n in workers+[a,c]:
            n.start()
        output['identities']={n.name:{'peer':n.peer,'public_key':n.public,'pid':n.proc.pid,'executable_sha256':digest(Path('/proc')/str(n.proc.pid)/'exe')} for n in nodes}
        require(all(v['executable_sha256']==(previous if role in ('A','W1') else manifest)['files_sha256']['entangled'] for role,v in output['identities'].items()),'live process image differs')
        pub,rest=plugin.split('/')
        name,version=rest.split('@')
        def counts():
            result={}
            for w in workers:
                metrics=w.rpc('metrics')['result']
                result[w.name]=sum(map(int,re.findall(r'(?m)^entangle_wasm_invocation_seconds_count\{[^}]*\} (\d+)$',metrics)))
            return result
        def open_work(coordinator, allowed):
            task_id=uuid.uuid4()
            nonce=secrets.token_hex(12)
            task={'id':str(task_id),'plugin':{'publisher':pub,'name':name,'version':version},'resources':{'cpu_cores':0.01,'gpu':None,'npu':None,'memory_bytes':0,'network_bandwidth_bps':0},'integrity':{'kind':'trusted-executor','allowlist':[list(bytes.fromhex(w.peer)) for w in allowed]},'timeout_ms':120000,'partial_result':'keep-signed','channel':{'credit_window':1,'max_chunk_bytes':8,'max_total_bytes':64,'heartbeat_ms':5000}}
            reply=coordinator.rpc('compute/stream/open',{'task':task,'input':list(nonce.encode())})
            return reply,task_id,f'Hello, {nonce}!'.encode()
        def read_chunk(coordinator, sid, worker, task_id, seq, expected):
            item=coordinator.rpc('compute/stream/read',sid)['result']
            require(item['kind']=='chunk' and item['seq']==seq, f'unexpected chunk {item}')
            chunk=bytes(item['bytes'])
            require(chunk==expected[8*seq:8*seq+8], 'chunk output differs')
            signed=(b'entangle/stream/chunk/1\0'+task_id.bytes+seq.to_bytes(8,'big')+item['timestamp_ms'].to_bytes(8,'big')+hashlib.sha256(chunk).digest())
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(worker.public)).verify(bytes(item['signature']),signed)
            output.setdefault('signed_chunks',[]).append(dict(task=str(task_id),worker=worker.name,seq=seq,timestamp_ms=item['timestamp_ms'],payload=chunk.hex(),signature=bytes(item['signature']).hex()))
        def trial(label, coordinator, allowed, expected_worker=None, mode='complete', wait_ready=False):
            started=time.monotonic()
            before=counts()
            attempts=[]
            while True:
                reply,task_id,data=open_work(coordinator,allowed)
                attempts.append(str(task_id))
                if 'error' not in reply or not wait_ready or time.monotonic()-started>=40:
                    break
                message=reply['error']['message']
                if 'no live workers' not in message and 'no worker satisfies' not in message and 'no eligible workers' not in message:
                    break
                time.sleep(.15)
            record={'stage':label,'coordinator':coordinator.name,'allowed':[w.name for w in allowed],'task_ids':attempts,'before':before}
            output['stages'].append(record)
            if 'error' in reply:
                record.update(error=reply['error'],after=counts(),elapsed_ms=round(1000*(time.monotonic()-started),2))
                require(record['after']==before, f'{label}: guest ran despite refusal')
                require(mode=='busy' and 'worker busy' in reply['error']['message'],f'{label}: {reply}')
                return
            require(mode!='busy', f'{label}: saturated worker unexpectedly admitted')
            sid=reply['result']['session']
            selected=bytes(reply['result']['executor']).hex()
            worker=next(w for w in allowed if w.peer==selected)
            record['executor']=worker.name
            if expected_worker is not None:
                require(worker is expected_worker, f'{label}: unexpected executor {worker.name}')
            chunks=(len(data)+7)//8
            for index in range(1 if mode=='hold' else chunks):
                read_chunk(coordinator,sid,worker,task_id,index,data)
            if mode!='hold':
                require(coordinator.rpc('compute/stream/read',sid)['result']['kind']=='finished', f'{label}: no EOF')
            after=counts()
            require(all(after[w.name]-before[w.name]==int(w is worker) for w in workers), f'{label}: unexpected worker invocations {before} {after}')
            record.update(after=after,verified_chunks=1 if mode=='hold' else chunks,expected_output_sha256=hashlib.sha256(data).hexdigest(),elapsed_ms=round(1000*(time.monotonic()-started),2))
            return (sid,task_id,data,worker) if mode=='hold' else worker

        for w in workers:
            trial('workers initially serving',c,[w],w,wait_ready=True)
        b=trial('observed initial preference',c,workers)
        d=next(w for w in workers if w is not b)
        output['preferred_and_alternate']=[b.name,d.name]
        held=[trial(f'hold {i+1}/32',a,[b],b,mode='hold',wait_ready=True) for i in range(32)]
        # A new independent coordinator process has no prior cached reports, routes
        # or in-flight reservations, and streaming opens do not expedite the poller.
        c.stop()
        c.start()
        output['coordinator_c_restarted_after_fill']={'pid':c.proc.pid,'exe_sha256':digest(Path('/proc')/str(c.proc.pid)/'exe')}
        require(output['coordinator_c_restarted_after_fill']['exe_sha256']==manifest['files_sha256']['entangled'],'restarted coordinator image')
        trial('saturated only',c,[b],mode='busy',wait_ready=True)
        trial('idle only',c,[d],d,wait_ready=True)
        trial('saturated and idle both eligible',c,[b,d],d)
        for sid,task_id,data,worker in held:
            for i in range(1,(len(data)+7)//8):
                read_chunk(a,sid,worker,task_id,i,data)
            require(a.rpc('compute/stream/read',sid)['result']['kind']=='finished','missing held-stream EOF')
        trial('released worker only',c,[b],b)

        def unary(label, allowed):
            nonce=secrets.token_hex(12)
            before=counts()
            reply=c.rpc('compute/dispatch',{'plugin_id':plugin,'input':list(nonce.encode()),'timeout_ms':2500,'cpu_cores':0.01,'memory_bytes':0,'gpu_required':False,'gpu_vram_min_bytes':0,'integrity':{'kind':'trusted-executor','allowlist':[w.peer for w in allowed]}})
            after=counts()
            row={'stage':label,'allowed':[w.name for w in allowed],'nonce':nonce,'before':before,'after':after}
            output['stages'].append(row)
            if 'error' in reply:
                row['error']=reply['error']
                require(before==after,'unary refusal executed a guest')
                return None,reply['error']['message']
            result=reply['result']
            worker=next(w for w in allowed if w.peer==result['chosen_peer'])
            require(bytes(result['output'])==f'Hello, {nonce}!'.encode(),'unary output differs')
            require(all(after[w.name]-before[w.name]==int(w is worker) for w in workers),'unary execution count differs')
            row.update(executor=worker.name,reason=result['reason'])
            return worker,None
        preferred,_=unary('before unload',workers)
        other=next(w for w in workers if w is not preferred)
        preferred.cli('plugins','unload',plugin)
        selected,error=unary('first request after unload',workers)
        if error:
            require('plugin-not-loaded' in error and preferred.peer in error,str(error))
        else:
            require(selected is other,'unloaded worker ran guest')
        output['typed_stale_plugin_refusal_observed']=error is not None
        selected,error=unary('next independent request after unload',workers)
        require(selected is other,f'alternate did not execute: {error}')
        preferred.cli('plugins','load',str(package))
        # A streaming request will not expedite the one-shot placement refresher.
        trial('ordinary poll restores reloaded worker',c,[preferred],preferred,wait_ready=True)
        selected,error=unary('reloaded worker only',[preferred])
        require(selected is preferred,str(error))
        output['source_after']=verify_source()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo',type=Path,required=True)
    parser.add_argument('--commit',required=True)
    parser.add_argument('--source',required=True)
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--manifest',type=Path,required=True)
    parser.add_argument('--previous-manifest',type=Path,required=True)
    parser.add_argument('--previous-archive',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    record={'started_utc':utc(),'scope':'Four isolated Linux daemons with explicit mutual trust over loopback QUIC; signed Wasm compute-to-stream adapter','limitations':'Daemon RPC exposes neither per-peer slot samples nor poll timestamps. Restarting C after fill and successful singleton controls establish fresh authenticated inventories through ordinary polling. RTT-based preferences may vary. A concurrent successful poll may skip the stale-unload refusal.'}
    with args.output.open('x') as out:
        try:
            run_acceptance(args,record)
            record['exit_code']=0
        except Exception as exc:
            record.update(exit_code=1,error=f'{type(exc).__name__}: {exc}')
            raise
        finally:
            record['finished_utc']=utc()
            json.dump(record,out,indent=2)
            out.write('\n')
if __name__=='__main__':
    main()
