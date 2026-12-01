#!/usr/bin/env python3
"""Set up four exact-release daemons, then run the normal RAW benchmark once."""
import argparse
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import traceback


OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[5]
PERF = OUT.parent / 'performance'
DECODER = Path('/workspace/.entanglement-dev/libraw/usr/bin')


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


perf = module('performance_driver', PERF / 'run.py')
sys.path.insert(0, str(ROOT / 'scripts'))
from benchmark_image_batch import Node, dispatch_frame, exchange, decoded


def checked_inputs(plan):
    for name, digest in plan['tool_sha256'].items():
        assert perf.sha(ROOT / name) == digest, name
    reference = ROOT / plan['fixed_reference']
    assert perf.sha(reference) == plan['fixed_reference_sha256']
    assert json.loads(reference.read_text())['verified_output_sha256'] == plan['expected_png_sha256']
    directory = Path(plan['input_dir'])
    for name, digest in plan['input_sha256'].items():
        assert perf.sha(directory / name) == digest, name
    return directory


def verify_identity(node):
    key = bytes.fromhex(node.key)
    fingerprint = subprocess.check_output([perf.B3SUM, '--no-names'], input=key, timeout=5).decode().strip()
    status = node.rpc('mesh/status', {})
    assert len(key) == 32 and fingerprint[:32] == status['local_peer_id'] == node.peer
    assert status['transports_active'] == ['iroh']
    return {'peer_id': node.peer, 'public_key': node.key, 'active_transports': status['transports_active']}


def readiness(coordinator, workers, plugin, result):
    qa = module('raw_readiness_fixture', ROOT / 'scripts/tests/image-dehaze-batch.py')
    payload = qa.warmup_png()
    result['readiness'] = []
    result['readiness_input_sha256'] = hashlib.sha256(payload).hexdigest()
    for worker in workers:
        deadline = time.monotonic() + 45
        request = dispatch_frame(plugin, payload, [worker.peer])
        while time.monotonic() < deadline:
            try:
                _, response = exchange(coordinator.sock, request)
                output = decoded(response)
                break
            except RuntimeError as error:
                if not any(text in str(error) for text in ('no live workers', 'no worker satisfies')):
                    raise
                time.sleep(0.15)
        else:
            raise TimeoutError(f'worker {worker.peer} failed directed readiness')
        data = bytes(output['output'])
        assert output['chosen_peer'] == worker.peer
        assert qa.decode_linear_png(data)[:2] == (32, 32)
        result['readiness'].append({'specified_peer': worker.peer, 'chosen_peer': output['chosen_peer'],
                                    'output_sha256': hashlib.sha256(data).hexdigest()})
    assert len(set(row['output_sha256'] for row in result['readiness'])) == 1


def prepare_cluster(temporary, stack, binaries, result):
    cli, daemon = (binaries / name for name in perf.EXECUTABLES)
    coordinator = Node(temporary / 'c', cli)
    workers = [Node(temporary / f'w{n}', cli) for n in range(3)]
    first = workers[0]
    wasm = ROOT / 'target/catalog-smoke/wasm32-wasip2/release/entangle_image_dehaze.wasm'
    first.command('plugins', 'install', 'image-dehaze', '--catalog', ROOT / 'plugins', '--wasm', wasm, '--no-load')
    package = first.home / '.entangle/plugins/image-dehaze'
    plugin = tomllib.loads((package / 'entangle.toml').read_text())['plugin']['id']
    result['package'] = {'id': plugin, 'files_sha256': {path.name: perf.sha(path) for path in package.iterdir()
                                                       if path.is_file()}}
    result['publisher_public_key'] = first.key
    assert result['package']['files_sha256']['plugin.wasm'] == perf.sha(wasm)
    assert 'plugin.wasm.sig' in result['package']['files_sha256']
    addresses = []
    for worker in workers:
        coordinator.trust(worker)
        worker.trust(coordinator)
        if worker is not first:
            worker.command('keyring', 'add', first.key, '--name', 'benchmark publisher')
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        worker.start(stack, daemon, port, [])
        worker.command('plugins', 'load', package)
        assert plugin in worker.rpc('plugins/list', {})['plugins']
        addresses.append(f'{worker.key}@127.0.0.1:{port}')
    coordinator.start(stack, daemon, 0, addresses)
    assert not coordinator.rpc('plugins/list', {})['plugins']
    assert len({node.peer for node in [coordinator, *workers]}) == 4
    result['identities'] = {'coordinator': verify_identity(coordinator),
                            'workers': [verify_identity(worker) for worker in workers]}
    readiness(coordinator, workers, plugin, result)
    return coordinator, workers, plugin


def verify_report(report, plan, result, input_manifest):
    assert report['input_manifest_sha256'] == perf.sha(input_manifest)
    assert report['cli_sha256'] == result['archive']['elf']['entangle']['sha256']
    assert (report['photographs'], report['jobs'], report['tile_edge']) == (2, plan['jobs'], plan['tile_edge_px'])
    workers = [w['peer_id'] for w in result['identities']['workers']]
    assert report['coordinator'] == result['identities']['coordinator']['peer_id']
    assert report['single_peer'] == workers[0] and report['mesh_workers'] == sorted(workers)
    trials = report['trials']
    sequence = [(pair, route) for pair, routes in enumerate(plan['pair_schedule']) for route in routes]
    assert trials and len(trials) <= len(sequence)
    assert [(arm['pair'], arm['route']) for arm in trials] == sequence[:len(trials)]
    result['verified_first_warmup_png_sha256'] = report['verified_output_sha256']
    result['first_warmup_matches_fixed_reference'] = report['verified_output_sha256'] == plan['expected_png_sha256']
    accepted = 0
    for index, arm in enumerate(trials):
        assert arm['warmup'] == (arm['pair'] == 0) and math.isfinite(arm['wall_s']) and arm['wall_s'] > 0
        failed = arm.get('failed_verification')
        if failed is not None:
            assert index == len(trials) - 1 and arm['exit_code'] == 0
            result['failed_arm_fixed_reference'] = {
                name: {'expected': plan['expected_png_sha256'][name], 'actual': failed['output_sha256'].get(name)}
                for name in plan['expected_png_sha256']}
            result['failed_arm'] = {'pair': arm['pair'], 'route': arm['route'], 'verification': failed}
            break
        if 'photos' not in arm:
            assert index == len(trials) - 1 and result['benchmark_command']['exit_code'] != 0
            break
        assert arm['exit_code'] == 0
        allowed = {workers[0]} if arm['route'] == 'single' else set(workers)
        assert set(arm['worker_tiles']) == allowed and all(count > 0 for count in arm['worker_tiles'].values())
        assert sum(arm['worker_tiles'].values()) == 18 and set(arm['photos']) == set(plan['input_sha256'])
        for name, photo in arm['photos'].items():
            assert set(photo['worker_tiles']) <= allowed
            assert sum(photo['worker_tiles'].values()) == (12 if name.endswith('.cr2') else 6)
            assert math.isfinite(photo['elapsed_ms']) and photo['elapsed_ms'] >= 0
        accepted += 1
    result['structurally_verified_arms'] = accepted
    completed = result['benchmark_command']['exit_code'] == 0
    if completed:
        assert len(trials) == accepted == len(sequence) and 'error' not in report
        assert result['first_warmup_matches_fixed_reference'], 'first warmup bytes did not match the independent reference'
        result['median_wall_s'] = report['median_wall_s']
        result['median_wall_speedup'] = report['median_wall_speedup']
    else:
        assert 'error' in report and 'median_wall_speedup' not in report and 'median_wall_s' not in report
    return completed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--preflight', action='store_true', help='verify camera inputs and fixture code without starting daemons')
    args = parser.parse_args()
    plan_path = OUT / 'preregistration.json'
    plan = json.loads(plan_path.read_text())
    expected = {'commit': plan['source_commit'], 'source_id': plan['source_id']}
    before = perf.source()
    assert before == expected
    input_dir = checked_inputs(plan)
    if args.preflight:
        qa = module('raw_readiness_fixture', ROOT / 'scripts/tests/image-dehaze-batch.py')
        assert qa.decode_linear_png(qa.warmup_png())[:2] == (32, 32)
        print('Verified both public camera RAW hashes, pinned package and decoder, prior exact PNG reference and directed readiness fixture.')
        return 0
    perf_plan = json.loads((PERF / 'preregistration.json').read_text())
    prior_path = (OUT / plan['not_before_seven_route_receipt']).resolve(strict=True)
    prior = json.loads(prior_path.read_text())
    assert prior['source_before'] == prior['source_after'] == before
    assert prior['timing_finished_utc'] and not prior.get('detected_active_builds')
    raw = OUT / 'first-series'
    raw.mkdir(exist_ok=False)
    result = {'source_before': before, 'started_utc': perf.utc(), 'plan_sha256': perf.sha(plan_path),
              'runner_sha256': perf.sha(Path(__file__)), 'shared_archive_verifier_sha256': perf.sha(PERF / 'run.py'),
              'seven_route_results_sha256': perf.sha(prior_path), 'exit_code': 1, 'error': None}
    os.environ.clear()
    os.environ.update(perf.ENV)
    os.environ['PATH'] = str(DECODER) + os.pathsep + os.environ['PATH']
    try:
        with tempfile.TemporaryDirectory(prefix='ent-raw-4b04-', dir='/tmp') as scratch, ExitStack() as stack:
            temp = Path(scratch)
            binaries = temp / 'release'
            result['archive'] = perf.verify_archive(perf_plan['archives']['B'], binaries)
            assert prior['archives']['B'] == result['archive']
            sources = temp / 'source'
            sources.mkdir()
            for name, digest in plan['input_sha256'].items():
                shutil.copyfile(input_dir / name, sources / name)
                assert perf.sha(sources / name) == digest
            manifest = raw / 'input-manifest.json'
            manifest.write_text(json.dumps(plan['input_sha256'], indent=2) + '\n')
            coordinator, workers, plugin = prepare_cluster(temp, stack, binaries, result)
            report_path = raw / 'benchmark-report.json'
            command = [sys.executable, '-B', 'scripts/benchmark_raw_batch.py', '--input-dir', sources,
                       '--manifest', manifest, '--cli', binaries / 'entangle', '--single-home', workers[0].home,
                       '--mesh-home', coordinator.home, '--scratch', temp, '--report', report_path,
                       '--plugin', plugin, '--trials', str(plan['measured_pairs']), '--jobs', str(plan['jobs']),
                       '--tile-edge', str(plan['tile_edge_px']), '--timeout', str(plan['timeout_seconds_per_batch'])]
            for worker in workers:
                command.extend(('--worker', worker.peer))
            arm = {'log': 'benchmark-command.log'}
            result['benchmark_command'] = arm
            result['cpu_samples'] = []
            result['cpu_before'] = perf.cgroup_usage()
            stop = threading.Event()
            monitor = threading.Thread(target=perf.monitor, args=(stop, result['cpu_samples']))
            monitor.start()
            try:
                perf.run_arm(command, os.environ.copy(), arm, raw, time.monotonic() + 240, 240)
            finally:
                stop.set()
                monitor.join()
                result['cpu_after'] = perf.cgroup_usage()
            if report_path.exists():
                completed = verify_report(json.loads(report_path.read_text()), plan, result, manifest)
                result['benchmark_completed'] = completed
            else:
                raise RuntimeError('benchmark exited before producing a report')
            for name in perf.EXECUTABLES:
                assert perf.sha(binaries / name) == result['archive']['elf'][name]['sha256']
            assert perf.sha(ROOT / result['archive']['archive']) == result['archive']['sha256']
            assert checked_inputs(plan) == input_dir
            result['detected_active_builds'] = [row for s in result['cpu_samples'] for row in s['active_builds']]
            assert not result['detected_active_builds'], 'shared benchmark lane was contended by known build processes'
            assert perf.source() == before
            if completed:
                result['exit_code'] = 0
    except BaseException:
        result['error'] = traceback.format_exc()
    finally:
        result.update(source_after=perf.source(), finished_utc=perf.utc(),
                      raw_files_sha256={str(p.relative_to(ROOT)): perf.sha(p) for p in sorted(raw.iterdir()) if p.is_file()})
        with (OUT / 'result.json').open('x') as file:
            json.dump(result, file, indent=2, allow_nan=False)
            file.write('\n')
    if result['error']:
        print(result['error'], file=sys.stderr)
    return result['exit_code']


if __name__ == '__main__':
    raise SystemExit(main())
