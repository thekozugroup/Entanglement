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
        old_root=Path('/workspace/Entanglement')
        old_manifest_path=old_root/'docs/testing/production-review/evidence/candidate-58e8db17/jammy-x86/jammy-linux-archive.json'
        old=json.loads(old_manifest_path.read_bytes())
        require(old['sha256']=='c39f3c984d75dd33bf15b8a08c75fc64e2e17ad9124383b957226e7f7a403a80','old artifact binding')
        require(old['source_id']==old['source_after']==old['source_before']=='sha256:8bce29798d39c26fac3b685b417601e0cfc9c97fbe3f87d31a57b6bf5af63479','old source binding')
        require(subprocess.check_output(['git','rev-parse','HEAD'],cwd=old_root,text=True).strip()==old['source_commit'],'old HEAD mismatch')
        output['direction']=args.direction
        binaries={}
        for version,m,path in [('old',old,Path(old['archive_path'])),('new',manifest,args.archive)]:
            require(digest(path)==m['sha256'],'archive digest mismatch')
            directory=base/version
            directory.mkdir()
            with tarfile.open(path) as archive:
                for name in ('entangled','entangle'):
                    entries=[entry for entry in archive if entry.isfile() and Path(entry.name).name==name]
                    require(len(entries)==1,'invalid archive')
                    with archive.extractfile(entries[0]) as source,(directory/name).open('xb') as dest:
                        shutil.copyfileobj(source,dest)
                    (directory/name).chmod(0o755)
                    require(digest(directory/name)==m['files_sha256'][name],'ELF mismatch')
            binaries[version]=(directory,m)
        nodes=[]
        output['per_node_archives']={}
        for name in ('A','C','W1','W2'):
            coordinator=name in ('A','C')
            version=('new' if coordinator else 'old') if args.direction=='new-to-old' else ('old' if coordinator else 'new')
            directory,m=binaries[version]
            node_dir=base/(name+'-bin')
            node_dir.mkdir()
            for exe in ('entangle','entangled'):
                os.link(directory/exe,node_dir/exe)
            nodes.append(helpers.Node(node_dir,base,name))
            output['per_node_archives'][name]=dict(role=version,archive=m['sha256'],commit=m['source_commit'],source=m['source_id'],daemon_sha256=m['files_sha256']['entangled'],cli_sha256=m['files_sha256']['entangle'])
        a,c,w1,w2=nodes
        for n in nodes:
            stack.callback(n.stop)
        workers=[w1,w2]
        package=w1.home/'signed-occupancy'
        fixture=base/'fixture'
        fixture.mkdir()
        shutil.copyfile(Path(__file__).with_name('entangle.toml'),fixture/'entangle.toml')
        w1.cli('plugins','build',fixture,'--wasm',args.guest,'--out',package)
        import tomllib
        plugin=tomllib.loads((package/'entangle.toml').read_text())['plugin']['id']
        w1.packages.append(str(package))
        for metadata in ('entangle.toml','plugin.wasm.sig'):
            if (package/metadata).is_file():
                shutil.copyfile(package/metadata,args.output.parent/('signed-'+metadata))
        output['package_files']={f.name:digest(f) for f in package.iterdir() if f.is_file()}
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
        require(all(v['executable_sha256']==output['per_node_archives'][name]['daemon_sha256'] for name,v in output['identities'].items()),'live process image differs')
        pub,rest=plugin.split('/')
        name,version=rest.split('@')
        output['live_worker_capacity_inputs']={}
        for worker in workers:
            proc=Path('/proc')/str(worker.proc.pid)
            cpu_max=(proc/'root/sys/fs/cgroup/cpu.max').read_text().strip()
            group=(proc/'cgroup').read_text().strip()
            affinity=sorted(os.sched_getaffinity(worker.proc.pid))
            require(group=='0::/', 'unexpected cgroup path')
            quota,period=map(int,cpu_max.split())
            output['live_worker_capacity_inputs'][worker.name]=dict(cpu_max=cpu_max,cgroup=group,affinity=affinity,source_derived_capacity_cores=min(len(affinity),quota/period))
        def counts():
            result={}
            for w in workers:
                metrics=w.rpc('metrics')['result']
                result[w.name]=sum(map(int,re.findall(r'(?m)^entangle_wasm_invocation_seconds_count\{[^}]*\} (\d+)$',metrics)))
            return result
        import concurrent.futures
        def invoke(caller, allowed, kind):
            nonce=secrets.token_hex(12)
            reply=caller.rpc('compute/dispatch',{'plugin_id':plugin,'input':list(f'{kind} {nonce}'.encode()),'timeout_ms':7500,'cpu_cores':0.01,'memory_bytes':0,'gpu_required':False,'gpu_vram_min_bytes':0,'integrity':{'kind':'trusted-executor','allowlist':[w.peer for w in allowed]}})
            require('result' in reply, str(reply))
            result=reply['result']
            worker=next(w for w in allowed if w.peer==result['chosen_peer'])
            observed_kind, observed_nonce, start, end=bytes(result['output']).decode().split()
            require((kind,nonce)==(observed_kind,observed_nonce),'guest nonce mismatch')
            return dict(kind=kind,nonce=nonce,worker=worker.name,start_ms=int(start),end_ms=int(end),reason=result['reason'],rpc_score=result['score'])
        for worker in workers:
            output['stages'].append(invoke(c,[worker],'brief'))
        preferred=invoke(c,workers,'brief')
        output['stages'].append(preferred)
        target=next(w for w in workers if w.name==preferred['worker'])
        c.stop()
        output['before']=counts()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future=executor.submit(invoke,a,[target],'hold')
            time.sleep(0.6)
            # New C process has no reservations or cached peer inventories.
            # The held request output supplies the independent in-guest clock interval.
            c.start()
            controls=[invoke(c,[worker],'brief') for worker in workers]
            output['fresh_directed_controls']=controls
            observed=invoke(c,workers,'brief')
            held=future.result()
        output.update(held=held,independent=observed,after=counts())
        require(held['end_ms']-held['start_ms']>=5900, 'guest sleep interval missing')
        require(all(output['after'][w.name]-output['before'][w.name]==sum(row['worker']==w.name for row in (held,observed,*controls)) for w in workers),'receiver count mismatch')
        output['guest_intervals_overlap']=held['start_ms']<=observed['start_ms']<=observed['end_ms']<=held['end_ms']
        output['controls_inside_hold']=all(held['start_ms']<=row['start_ms']<=row['end_ms']<=held['end_ms'] for row in controls)
        output['selected_occupied']=held['worker']==observed['worker']
        output['source_after']=verify_source()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo',type=Path,required=True)
    parser.add_argument('--commit',required=True)
    parser.add_argument('--source',required=True)
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--manifest',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--guest',type=Path,required=True)
    parser.add_argument('--direction',choices=('new-to-old','old-to-new'),required=True)
    args=parser.parse_args()
    record={'started_utc':utc(),'scope':'Four explicitly paired Linux daemons on one machine. Observational unary selection; no saturation claim.'}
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
