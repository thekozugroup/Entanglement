"""Run only from a frozen, hash-bound A/B manifest after timing clearance."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import socket
import struct
import tarfile
import tempfile
import time
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = Path('/workspace/Entanglement')
A_SHA = 'c39f3c984d75dd33bf15b8a08c75fc64e2e17ad9124383b957226e7f7a403a80'
GOLD = 'cc355f03ea0cd50472e113b2b92509bca56458ad637152b33f5fbb28eeac441b'
JPG = Path('/usr/share/matplotlib/mpl-data/sample_data/grace_hopper.jpg')
WASM = ROOT/'target/catalog-smoke/wasm32-wasip2/release/entangle_image_resize.wasm'
sha = lambda data: hashlib.sha256(data).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def record_batch(m, client, frames, cases, allowed, record, peers):
    raws = []
    offsets = []
    rows = record['jobs'] = []
    record['cpu_seconds_before']=m.cpu_times(peers)
    record['start_ns']=time.time_ns()
    begin = time.monotonic_ns()
    for message in frames:
        send = time.time_ns()
        elapsed, data = m.exchange(client.sock, message)
        receive = time.time_ns()
        rows.append(dict(send_ns=send, received_ns=receive, latency_ms=elapsed*1000))
        offsets.append(abs(receive-send-int(elapsed*1e9)))
        raws.append(data)
    span = (time.monotonic_ns()-begin)/1e9
    record['finish_ns']=time.time_ns()
    record['cpu_seconds_after']=m.cpu_times(peers)
    record['worker_cpu_delta_s']={p:record['cpu_seconds_after'][p]-v for p,v in record['cpu_seconds_before'].items()}
    digests = []
    for row, raw, case in zip(rows, raws, cases, strict=True):
        result = m.decoded(raw)
        check(result['chosen_peer'] in allowed, 'outside allowed peers')
        digest, error = m.verify_png(bytes(result['output']), case[1])
        digests.append(bytes.fromhex(digest))
        row.update(peer=result['chosen_peer'], reason=result['reason'], sha256=digest, pixel_error=error)
    record.update(wall_s=span, images_s=len(rows)/span, max_clock_error_ns=max(offsets),
                  p95_ms=sorted(r['latency_ms'] for r in rows)[math.ceil(.95*len(rows))-1],
                  png_sha256=sha(b''.join(digests)))
    check(record['png_sha256']==GOLD and max(offsets)<20_000_000,'golden or clock mismatch')


def unpack(binding, path):
    archive=Path(binding['archive'])
    check(sha(archive.read_bytes())==binding['sha256'],'archive mismatch')
    path.mkdir()
    with tarfile.open(archive) as files:
        for name in ('entangle','entangled'):
            members=[m for m in files.getmembers() if m.isfile() and Path(m.name).name==name]
            check(len(members)==1,'invalid ELF entry')
            member=files.extractfile(members[0]).read()
            check(sha(member)==binding['elf'][name],'ELF mismatch')
            (path/name).write_bytes(member)
            (path/name).chmod(0o755)


def arm(m, binding, plan, record, folder, cases, thumb):
    peer_dir=folder/'bin'
    unpack(binding,peer_dir)
    cli=peer_dir/'entangle'
    daemon=peer_dir/'entangled'
    a,c,w1,w2=[m.Node(folder/n,cli) for n in ('A','C','W1','W2')]
    workers=[w1,w2]
    ids=[w.peer for w in workers]
    for coord in (a,c):
        for worker in workers:
            coord.trust(worker)
            worker.trust(coord)
    w2.command('keyring','add',w1.key,'--name','QA publisher')
    w1.command('plugins','install','image-resize','--catalog',ROOT/'plugins','--wasm',WASM,'--no-load')
    img_pkg=w1.home/'.entangle/plugins/image-resize'
    bg_pkg=folder/'histogram-package'
    w1.command('plugins','build',HERE/'fixture','--wasm',plan['histogram_component'],'--out',bg_pkg)
    names=[tomllib.loads((pkg/'entangle.toml').read_text())['plugin']['id'] for pkg in (img_pkg,bg_pkg)]
    record['packages']={pkg.name:{f.name:sha(f.read_bytes()) for f in pkg.iterdir() if f.is_file()} for pkg in (img_pkg,bg_pkg)}
    with ExitStack() as stack:
        routes=[]
        record['live_processes']={}
        def start(node,port,routes,cpu):
            node.start(stack,daemon,port,routes,cpu=cpu)
            check(sha(Path(f'/proc/{node.pid}/exe').read_bytes())==binding['elf']['entangled'],'live ELF mismatch')
            threads={t.name:sorted(os.sched_getaffinity(int(t.name))) for t in Path(f'/proc/{node.pid}/task').iterdir()}
            record['live_processes'][node.home.name]=dict(peer=node.peer,pid=node.pid,thread_affinity=threads,requested_core=cpu,live_elf_sha256=sha(Path(f'/proc/{node.pid}/exe').read_bytes()),recorded_ns=time.time_ns())
            check(all(v==[cpu] for v in threads.values()),'unexpected thread affinity')
        for i,w in enumerate(workers):
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                sock.bind(('127.0.0.1',0))
                port=sock.getsockname()[1]
            start(w,port,[],i)
            for pkg in (img_pkg,bg_pkg):
                w.command('plugins','load',pkg)
            routes.append(f'{w.key}@127.0.0.1:{port}')
        start(a,0,routes,2)
        check(not a.rpc('plugins/list',{})['plugins'],'unexpected coordinator plugin')
        frames=[m.dispatch_frame(names[0],data,ids) for data,_ in cases]
        def directed(coord):
            intervals=[]
            for peer in ids:
                t=time.time_ns()
                reply=m.decoded(m.exchange(coord.sock,m.dispatch_frame(names[0],cases[0][0],[peer]))[1])
                u=time.time_ns()
                check(reply['chosen_peer']==peer,'directed control misplaced')
                digest,_=m.verify_png(bytes(reply['output']),cases[0][1])
                intervals.append(dict(peer=peer,send_ns=t,received_ns=u,sha256=digest))
            return intervals
        worker_pids={w.peer:w.pid for w in workers}
        record['warmup']=directed(a)
        record_batch(m,a,frames,cases,ids,record.setdefault('idle',{}),worker_pids)
        check(all(row['sha256']==record['idle']['jobs'][0]['sha256'] for row in record['warmup']),'control image differs')
        peer=Counter(r['peer'] for r in record['idle']['jobs']).most_common(1)[0][0]
        record['background_peer']=peer
        pid=next(w.pid for w in workers if w.peer==peer)
        def cpu():
            return m.cpu_times({'worker':pid})['worker']
        basecpu=cpu()
        record['background_cpu_samples']=[dict(at_ns=time.time_ns(),cpu_s=basecpu)]
        started=time.monotonic()
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut=pool.submit(m.exchange,a.sock,m.dispatch_frame(names[1],thumb,[peer]))
            while cpu()-basecpu<0.15:
                check(time.monotonic()-started<4 and not fut.done(),'no independent receiver CPU activity')
                time.sleep(.025)
            record['background_cpu_samples'].append(dict(at_ns=time.time_ns(),cpu_s=cpu()))
            start(c,0,routes,3)
            check(not c.rpc('plugins/list',{})['plugins'],'unexpected coordinator plugin')
            record['live_controls']=directed(c)
            record_batch(m,c,frames,cases,ids,record.setdefault('loaded',{}),worker_pids)
            response=m.decoded(fut.result()[1])
            final_cpu=cpu()
            record['background_cpu_samples'].append(dict(at_ns=time.time_ns(),cpu_s=final_cpu))
            ratio=(final_cpu-basecpu)/(time.monotonic()-started)
        check(response['chosen_peer']==peer,'background misplaced')
        data=bytes(response['output'])
        check(len(data)==6184,'invalid background result')
        start_ns,end_ns=(int.from_bytes(data[i:i+16],'little') for i in (0,16))
        passes,*counts=struct.unpack_from('<769Q',data,32)
        expected=[thumb[channel::3].count(value)*passes for channel in range(3) for value in range(256)]
        record['background']=dict(start_ns=start_ns,end_ns=end_ns,passes=passes,sha256=sha(data),cpu_ratio=ratio)
        check(0<passes<=1_000_000 and counts==expected,'background histogram mismatch')
        check(all(row['sha256']==record['idle']['jobs'][0]['sha256'] for row in record['live_controls']),'control image differs')
        check(all(start_ns<r['send_ns']<=r['received_ns']<end_ns for r in record['live_controls']+record['loaded']['jobs']),'incomplete overlap')
        check(ratio>=.60,'low background CPU usage')


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('plan',type=Path)
    parser.add_argument('output',type=Path)
    args=parser.parse_args()
    plan=json.loads(args.plan.read_bytes())
    check(plan['timing_clearance'] and plan['A']['sha256']==A_SHA and plan['B']['sha256']!=A_SHA,'invalid campaign binding')
    for binding in (plan['A'],plan['B']):
        check(len(binding['commit'])==40 and len(binding['source'])==71,'source identity missing')
        manifest=Path(binding['manifest'])
        check(sha(manifest.read_bytes())==binding['manifest_sha256'],'archive receipt mismatch')
        receipt=json.loads(manifest.read_bytes())
        check(receipt['exit_code']==0 and receipt['official_host_gate'] and receipt['sha256']==binding['sha256'],'invalid portable release receipt')
        check(all(receipt['files_sha256'][n]==binding['elf'][n] for n in ('entangle','entangled')),'receipt binaries differ')
        check(receipt['source_before']==receipt['source_after']==binding['source'],'receipt source drift')
        check(receipt['source_commit']==binding['commit'] and receipt['source_id']==binding['source'],'receipt source mismatch')
    for file,digest in [(WASM,'b3ad4285a7f71a0377291a4e13676883bb419e815f7fe7e44b9771e615e44983'),(JPG,'a8ca6d734765703b09728ab47fe59f473d93ae3967fc24c7c0288c3c7adb7130'),(Path(plan['histogram_component']),plan['histogram_sha256'])]:
        check(sha(file.read_bytes())==digest,'fixture changed')
    script=ROOT/'scripts/benchmark_image_batch.py'
    check(sha(script.read_bytes())=='c181ac3f2d63b4c2696aa38c1a87eaf3cfc6340a1d69f41ceeca67b4ceda2daf','catalog driver changed')
    spec=importlib.util.spec_from_file_location('catalog_bench',script)
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    check(m.Image.__version__=='12.2.0','different image codec')
    cases=m.corpus(JPG)
    check(sha(b''.join(c[0] for c in cases))=='ad7339e9a76e3f5778f0a97a55bd77620a54fcab30324e9458282b5fad1ee5ac','different input corpus')
    with m.Image.open(JPG) as image:
        thumb=image.convert('RGB').resize((64,64),m.Image.Resampling.LANCZOS).tobytes()
    check(set(range(5))<=os.sched_getaffinity(0),'insufficient CPUs')
    cores=[Path(f'/sys/devices/system/cpu/cpu{i}/topology/core_id').read_text().strip() for i in range(5)]
    check(len(set(cores))==5 and Path('/sys/fs/cgroup/cpu.max').read_text().strip()=='400000 100000','CPU topology or quota differs')
    os.sched_setaffinity(0,{4})
    args.output.mkdir()
    (args.output/'host.json').write_text(json.dumps(dict(cores=cores,driver_affinity=sorted(os.sched_getaffinity(0)),quota=Path('/sys/fs/cgroup/cpu.max').read_text().strip()),indent=2)+'\n')
    for i,label in enumerate('ABBA',1):
        record={'release':label,'binding':plan[label],'driver_sha256':sha(Path(__file__).read_bytes()),'plan_sha256':sha(args.plan.read_bytes()),'thumb_sha256':sha(thumb),'cpu_stat_before':Path('/sys/fs/cgroup/cpu.stat').read_text()}
        try:
            with tempfile.TemporaryDirectory(prefix='ent-occupancy-compare-') as tmp:
                arm(m,plan[label],plan,record,Path(tmp),cases,thumb)
            record['valid']=True
        except Exception as exc:
            record.update(valid=False,error=f'{type(exc).__name__}: {exc}')
        finally:
            record['cpu_stat_after']=Path('/sys/fs/cgroup/cpu.stat').read_text()
            (args.output/f'{i}-{label}.json').write_text(json.dumps(record,indent=2)+'\n')
    rows=[json.loads(f.read_bytes()) for f in sorted(args.output.glob('[1-4]-*.json'))]
    summary={'all_four_valid':all(r['valid'] for r in rows)}
    if summary['all_four_valid']:
        summary['matched_new_over_old']=[{key:b['loaded'][key]/a['loaded'][key] for key in ('images_s','p95_ms')} for a,b in ((rows[0],rows[1]),(rows[3],rows[2]))]
    (args.output/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    return 0 if summary['all_four_valid'] else 1


if __name__=='__main__':
    raise SystemExit(main())
