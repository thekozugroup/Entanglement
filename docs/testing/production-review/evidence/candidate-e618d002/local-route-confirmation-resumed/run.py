"""Confirm two local-route observations with warmed, fixed-package benchmarks."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import traceback

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[5]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


PERF = module('headline', OUT.parent / 'performance/run.py')
IMAGE = module('fixed_image', ROOT / 'scripts/benchmark_image_batch.py')


def write(path, result):
    with path.open('x') as file:
        json.dump(result, file, indent=2, allow_nan=False)
        file.write('\n')


def dispatch(socket, frames):
    with ThreadPoolExecutor(max_workers=4) as pool:
        start = time.perf_counter()
        results = list(pool.map(lambda frame: IMAGE.exchange(socket, frame), frames))
        wall = time.perf_counter() - start
    return wall, [(elapsed * 1000, IMAGE.decoded(response)) for elapsed, response in results]


def metrics(wall, records):
    latencies = sorted(row['latency_ms'] for row in records)
    return {'wall_s': wall, 'p95_ms': latencies[math.ceil(.95 * len(records)) - 1],
            'p50_ms': latencies[math.ceil(.50 * len(records)) - 1], 'rate': len(records) / wall}


def greeting(node, package, count, offset):
    values = [f'job{sequence:08x}' for sequence in range(offset, offset + count)]
    frames = [
        IMAGE.frame('compute/dispatch', {'plugin_id': package, 'input': list(value.encode()),
                    'timeout_ms': 5000, 'cpu_cores': .01, 'memory_bytes': 0,
                    'gpu_required': False, 'gpu_vram_min_bytes': 0, 'integrity': {'kind': 'none'}})
        for value in values
    ]
    wall, responses = dispatch(node.sock, frames)
    records = []
    for value, (latency, response) in zip(values, responses, strict=True):
        output = bytes(response['output']).decode()
        record = {'input': value, 'output': output, 'latency_ms': latency, 'peer': response['chosen_peer']}
        records.append(record)
        assert output == f'Hello, {value}!' and record['peer'] == node.peer
    return metrics(wall, records), records


def image(node, package, cases, expected, outputs):
    frames = [IMAGE.dispatch_frame(package, payload, [node.peer]) for payload, _ in cases]
    wall, responses = dispatch(node.sock, frames)
    records = []
    for index, (latency, response) in enumerate(responses):
        output = bytes(response['output'])
        digest, error = IMAGE.verify_png(output, cases[index][1])
        dest = outputs / f'{digest}.png'
        if not dest.exists():
            dest.write_bytes(output)
        record = {'input': index, 'output_sha256': digest, 'latency_ms': latency,
                  'peer': response['chosen_peer'], 'max_channel_mae': error}
        records.append(record)
        assert record['peer'] == node.peer
        assert expected is None or digest == expected[index]
    return metrics(wall, records), records


def packages(temp, binaries, plan):
    publisher = IMAGE.Node(temp / 'publisher', binaries['A'] / 'entangle')
    greeting = temp / 'hello-source'
    greeting.mkdir()
    (greeting / 'entangle.toml').write_text(
        '[plugin]\nid="PUBLISHER_PLACEHOLDER/test-plugin@0.1.0"\nversion="0.1.0"\n'
        'tier=1\nruntime="wasm"\ndescription="rpc integration test plugin"\n'
    )
    hello = temp / 'hello-signed'
    publisher.command('plugins', 'build', greeting, '--wasm', ROOT / plan['hello_wasm'], '--out', hello)
    publisher.command('plugins', 'install', 'image-resize', '--catalog', ROOT / 'plugins',
                      '--wasm', ROOT / plan['image']['wasm'], '--no-load')
    return publisher, {'greeting': hello, 'image': publisher.home / '.entangle/plugins/image-resize'}


def setup(temp, binaries, plan, stack, result, frames, raw):
    publisher, dirs = packages(temp, binaries, plan)
    nodes = {}
    result['daemons'] = []
    results = raw / 'outputs'
    results.mkdir()
    golden = None
    for route in ('greeting', 'image'):
        path = dirs[route]
        artifact = tomllib.loads((path / 'entangle.toml').read_text())['plugin']['id']
        retained = raw / f'{route}-package'
        retained.mkdir()
        for name in ('entangle.toml', 'plugin.wasm.sig'):
            (retained / name).write_bytes((path / name).read_bytes())
        source_wasm = ROOT / (plan['hello_wasm'] if route == 'greeting' else plan['image']['wasm'])
        assert PERF.sha(path / 'plugin.wasm') == PERF.sha(source_wasm)
        for label in ('A0', 'B0', 'A1', 'B1'):
            started = time.monotonic()
            directory = binaries[label[0]]
            worker = IMAGE.Node(temp / (route[0] + label), directory / 'entangle')
            worker.env['TOKIO_WORKER_THREADS'] = str(2 if route == 'greeting' else 4)
            worker.command('keyring', 'add', publisher.key, '--name', 'confirmation fixture signer')
            worker.trust(publisher)
            worker.start(stack, directory / 'entangled', 0, [])
            assert worker.rpc('mesh/status', {})['local_peer_id'] == worker.peer
            assert worker.rpc('mesh/status', {})['transports_active'] == ['iroh']
            worker.command('plugins', 'load', path)
            assert artifact in worker.rpc('plugins/list', {})['plugins']
            assert sorted(os.sched_getaffinity(worker.pid)) == result['host']['cpu_affinity']
            setup_ms = (time.monotonic() - started) * 1000
            nodes[route, label] = (worker, artifact)
            if route == 'greeting':
                first, _ = greeting(worker, artifact, 1, 0)
                warm, _ = greeting(worker, artifact, plan['greeting_warmup'], 1)
            else:
                first, _ = image(worker, artifact, frames[:1], None, results)
                warm, rows = image(worker, artifact, frames, golden, results)
                golden = [row['output_sha256'] for row in rows]
                assert hashlib.sha256(b''.join(bytes.fromhex(item) for item in golden)).hexdigest() == plan['image']['png_digest_list_sha256']
            result['daemons'].append({'route': route, 'label': label, 'pid': worker.pid,
                                      'peer': worker.peer, 'package': artifact,
                                      'setup_ms': setup_ms, 'first': first, 'warmup': warm})
    return nodes, golden


def summarize(blocks, plan):
    summary = {}
    for route in ('greeting', 'image'):
        summary[route] = {}
        for metric in ('p95_ms', 'rate'):
            paired = []
            repeat = []
            for block in blocks:
                a, b = [arm[route]['metrics'][metric] for arm in block['arms']]
                x, y = block['order']
                if x[0] == y[0]:
                    repeat.append(max(a, b) / min(a, b))
                else:
                    paired.append(b / a if x[0] == 'A' else a / b)
            misses = [x > plan['p95_ratio_limit'] if metric == 'p95_ms'
                      else x < plan['throughput_ratio_limit'] for x in paired]
            median = statistics.median(paired)
            magnitude = median if metric == 'p95_ms' else 1 / median
            summary[route][metric] = {'ratios_B_over_A': paired, 'same_build_spreads_A_then_B': repeat,
                                      'median_B_over_A': median, 'threshold_misses': sum(misses),
                                      'persistent_above_repeat_noise': sum(misses) >= 5 and magnitude > max(repeat)}
    return summary


def observe(plan, result, raw, temp, binaries, stack):
    cases = IMAGE.corpus(ROOT / plan['image']['jpg'])
    assert hashlib.sha256(b''.join(data for data, _ in cases)).hexdigest() == plan['image']['input_sha256']
    nodes, golden = setup(temp, binaries, plan, stack, result, cases, raw)
    result['windows'] = []
    result['cpu_samples'] = []
    stop = threading.Event()
    monitor = threading.Thread(target=PERF.monitor, args=(stop, result['cpu_samples']))
    monitor.start()
    deadline = time.monotonic() + plan['measurement_budget_s']
    try:
        for block_index, order in enumerate(plan['order'], 1):
            block = {'block': block_index, 'order': order, 'arms': []}
            result['windows'].append(block)
            for arm_index, label in enumerate(order, 1):
                assert time.monotonic() < deadline, 'measurement budget exhausted'
                arm = {'label': label, 'started_utc': PERF.utc(), 'cpu_before': PERF.cgroup_usage()}
                block['arms'].append(arm)
                for route in ('greeting', 'image'):
                    worker, package = nodes[route, label]
                    if route == 'greeting':
                        value, records = greeting(worker, package, plan['greeting_requests'], block_index * plan['greeting_requests'])
                    else:
                        batches = [image(worker, package, cases, golden, raw / 'outputs') for _ in range(plan['image_batches'])]
                        value = {'rate': statistics.median(metrics['rate'] for metrics, _ in batches),
                                 'p95_ms': statistics.median(metrics['p95_ms'] for metrics, _ in batches),
                                 'batches': [metrics for metrics, _ in batches]}
                        records = [records for _, records in batches]
                    log = f'{block_index}-{arm_index}-{label}-{route}.json'
                    write(raw / log, records)
                    arm[route] = {'metrics': value, 'log': log}
                arm.update(finished_utc=PERF.utc(), cpu_after=PERF.cgroup_usage())
    finally:
        stop.set()
        monitor.join()
    result['active_builds'] = [row for sample in result['cpu_samples'] for row in sample['active_builds']]
    allowed = {os.getpid(), *(node.pid for node, _ in nodes.values())}
    other = [{row['comm'] for row in sample['top_processes']
              if row['pid'] not in allowed and row['cores'] >= .20}
             for sample in result['cpu_samples']]
    result['sustained_unrelated_processes'] = sorted(set().union(*(left & right for left, right in zip(other, other[1:]))))
    assert not result['active_builds'] and not result['sustained_unrelated_processes'], 'contended host'
    result['comparison'] = summarize(result['windows'], plan)


def main():
    plan_path = OUT / 'preregistration.json'
    plan = json.loads(plan_path.read_text())
    for relative, digest in plan['bindings_sha256'].items():
        assert PERF.sha(ROOT / relative) == digest, relative
    assert PERF.sha(Path(__file__)) == plan['runner_sha256']
    assert PERF.source() == plan['source']
    host = json.loads((OUT.parent / 'performance/results.json').read_text())['host']
    assert sorted(os.sched_getaffinity(0)) == host['cpu_affinity']
    assert Path('/sys/fs/cgroup/cpu.max').read_text().strip() == host['cpu_max']
    if sys.argv[1:] == ['--preflight']:
        assert IMAGE.pillow_version == plan['image']['pillow_version']
        print('Local-only confirmation bindings and host passed preflight.')
        return 0
    assert not sys.argv[1:]
    raw = OUT / 'first-series'
    raw.mkdir()
    result = {'host': host, 'started_utc': PERF.utc(), 'plan_sha256': PERF.sha(plan_path),
              'runner_sha256': PERF.sha(Path(__file__)), 'archives': {}, 'exit_code': 1}
    try:
        with tempfile.TemporaryDirectory(prefix='ent-lx-', dir='/tmp') as scratch, ExitStack() as stack:
            temp = Path(scratch)
            binaries = {label: temp / label for label in plan['archives']}
            for label in binaries:
                result['archives'][label] = PERF.verify_archive(plan['archives'][label], binaries[label])
            observe(plan, result, raw, temp, binaries, stack)
            for label, archive in result['archives'].items():
                assert PERF.sha(ROOT / archive['archive']) == archive['sha256']
                assert PERF.sha(ROOT / archive['receipt']) == archive['receipt_sha256']
                assert all(PERF.sha(binaries[label] / name) == entry['sha256'] for name, entry in archive['elf'].items())
        assert PERF.source() == plan['source']
        result['exit_code'] = 0
    except BaseException:
        result['error'] = traceback.format_exc()
        print(result['error'], file=sys.stderr)
    finally:
        result['finished_utc'] = PERF.utc()
        result['raw_files_sha256'] = {str(file.relative_to(raw)): PERF.sha(file) for file in sorted(raw.rglob('*')) if file.is_file()}
        write(OUT / 'results.json', result)
    return result['exit_code']


if __name__ == '__main__':
    raise SystemExit(main())
