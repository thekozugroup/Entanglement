#!/usr/bin/env python3
"""Run the fixed same-Jammy supplemental local greeting and image diagnostic."""
import importlib.util
import json
import statistics
import tempfile
import threading
import time
import traceback
from pathlib import Path


OUTPUT = Path(__file__).resolve().parent
ROOT = OUTPUT.parents[5]
OLDER = OUTPUT.parent.parent / 'candidate-3a2a1cbf' / 'performance'
LOADER = importlib.util.spec_from_file_location('sealed_performance_driver', OLDER / 'run.py')
PERF = importlib.util.module_from_spec(LOADER)
LOADER.loader.exec_module(PERF)


def invoke(plan, pair, archives, raw, result, deadline):
    arms = []
    row = {'pair': pair['pair'], 'kind': pair['kind'], 'arms': arms}
    result['pairs'].append(row)
    greeting = plan['greeting']
    for index, label in enumerate(pair['order'], 1):
        arm = {'release': label, 'position': index, 'log': f"{pair['pair']}-{index}-{label}.log"}
        arms.append(arm)
        arm['cpu_before'] = PERF.cgroup_usage()
        try:
            stdout = PERF.run_arm(
                [greeting['driver'], 'benchmark::measure_dispatch', '--exact', '--ignored', '--nocapture'],
                {**PERF.ENV, 'ENTANGLE_BENCH_DAEMON': str(archives[label] / 'entangled')},
                arm, raw, deadline, 90,
            )
        finally:
            arm['cpu_after'] = PERF.cgroup_usage()
        arm['greeting_cpu_delta'] = {key: arm['cpu_after'][key] - value for key, value in arm['cpu_before'].items()}
        assert arm['exit_code'] == 0
        arm['metrics'] = PERF.greeting_metrics(stdout, greeting)
        image = plan['image']
        image_arm = {'log': f"{pair['pair']}-{index}-{label}-image.log"}
        arm['image'] = image_arm
        output = raw / f"{pair['pair']}-{index}-{label}-image.json"
        args = [ROOT / image['python'], '-B', image['script'], '--bin-dir', archives[label], '--wasm',
                image['wasm'], '--image', image['jpg'], '--results', output]
        image_arm['cpu_before'] = PERF.cgroup_usage()
        try:
            PERF.run_arm(args, PERF.ENV, image_arm, raw, deadline, 120)
        finally:
            image_arm['cpu_after'] = PERF.cgroup_usage()
        image_arm['cpu_delta'] = {key: image_arm['cpu_after'][key] - value for key, value in image_arm['cpu_before'].items()}
        assert image_arm['exit_code'] in (0, 2)
        data = json.loads(output.read_text())
        assert (image_arm['exit_code'] == 0) == data['throughput_target_met']
        PERF.verify_image(data, image, result['archives'][label]['elf']['entangled']['sha256'])
        image_arm['results'] = output.name
        local = [row for row in data['trials'] if row['route'] == 'local']
        arm['metrics']['image local'] = {
            'p50_ms': statistics.median(row['p50_ms'] for row in local),
            'p95_ms': statistics.median(row['p95_ms'] for row in local),
            'rate': statistics.median(row['images_s'] for row in local),
        }
    row['routes'] = {}
    for route in plan['primary_routes']:
        if pair['kind'] == 'cross_archive':
            by_release = {arm['release']: arm['metrics'][route] for arm in arms}
            row['routes'][route] = {
                'p95_B_over_A': by_release['B']['p95_ms'] / by_release['A']['p95_ms'],
                'throughput_B_over_A': by_release['B']['rate'] / by_release['A']['rate'],
            }
        else:
            first, second = (arm['metrics'][route] for arm in arms)
            row['routes'][route] = {
                metric: max(first[key], second[key]) / min(first[key], second[key])
                for metric, key in (('p95_larger_over_smaller', 'p95_ms'),
                                    ('throughput_larger_over_smaller', 'rate'))
            }

def main():
    plan_file = OUTPUT / 'preregistration.json'
    plan = json.loads(plan_file.read_text())
    primary = OUTPUT.parent / 'performance' / 'results.json'
    reference = OUTPUT.parent / 'raw-batch' / 'result.json'
    remote = OUTPUT.parent / 'same-jammy-remote-supplement' / 'results.json'
    assert primary.is_file() and reference.is_file() and remote.is_file()
    assert json.loads(remote.read_text())['exit_code'] == 0
    assert PERF.sha(primary) == plan['primary_results_sha256']
    PERF.verify_inputs(plan)
    primary_result = json.loads(primary.read_text())
    assert primary_result['exit_code'] == 0
    assert not primary_result['detected_active_builds']
    assert any(not primary_result['comparisons'][route]['meets_both_limits']
               for route in plan['primary_routes']), 'primary route thresholds met'
    assert primary_result['plan_sha256'] == PERF.sha(primary.with_name('preregistration.json'))
    assert primary_result['source_before'] == primary_result['source_after'] == plan['host_source']
    assert 'timing_finished_utc' in json.loads(primary.read_text())
    assert PERF.sha(OLDER / 'results.json') == plan['original_results_sha256']
    assert PERF.sha(OLDER / 'run.py') == plan['shared_driver_sha256']
    assert PERF.source() == plan['host_source']
    bindings = {**plan['greeting']['source_sha256'],
                plan['greeting']['driver']: plan['greeting']['driver_sha256']}
    assert all(PERF.sha(ROOT / path) == digest for path, digest in bindings.items())
    raw = OUTPUT / 'first-series'
    raw.mkdir(exist_ok=False)
    result = {
        'started_utc': PERF.utc(), 'host_source': PERF.source(), 'plan_sha256': PERF.sha(plan_file),
        'runner_sha256': PERF.sha(Path(__file__)), 'primary_results_sha256': PERF.sha(primary),
        'primary_raw_sha256': PERF.sha(reference), 
        'remote_sha256': PERF.sha(remote), 'archives': {}, 'pairs': [],
        'cpu_samples': [], 'exit_code': 1, 'error': None,
    }
    try:
        with tempfile.TemporaryDirectory(prefix='entangle-remote-single-', dir='/tmp') as scratch:
            archives = {label: Path(scratch) / label for label in plan['archives']}
            for label, destination in archives.items():
                result['archives'][label] = PERF.verify_archive(plan['archives'][label], destination)
                assert result['archives'][label] == primary_result['archives'][label]
            stop = threading.Event()
            observer = threading.Thread(target=PERF.monitor, args=(stop, result['cpu_samples']))
            observer.start()
            try:
                deadline = time.monotonic() + plan['max_runtime_seconds']
                for pair in plan['pairs']:
                    invoke(plan, pair, archives, raw, result, deadline)
            finally:
                stop.set()
                observer.join()
            result['active_builds'] = [row for sample in result['cpu_samples'] for row in sample['active_builds']]
            assert not result['active_builds']
            result['local_diagnostics'] = {}
            for route in plan['primary_routes']:
                cross = [pair['routes'][route] for pair in result['pairs'] if pair['kind'] == 'cross_archive']
                repeat = [pair['routes'][route] for pair in result['pairs'] if pair['kind'] != 'cross_archive']
                p95 = [row['p95_B_over_A'] for row in cross]
                rate = [row['throughput_B_over_A'] for row in cross]
                max_p95, min_rate = plan['p95_B_over_A_max'], plan['throughput_B_over_A_min']
                result['local_diagnostics'][route] = {
                    'p95_ratios': p95, 'throughput_ratios': rate, 'repeat_spreads': repeat,
                    'p95_median': statistics.median(p95), 'throughput_median': statistics.median(rate),
                    'p95_exceeds_in_at_least_three_of_four': sum(ratio > max_p95 for ratio in p95) >= 3,
                    'throughput_misses_in_at_least_three_of_four': sum(ratio < min_rate for ratio in rate) >= 3,
                    'both_miss_in_at_least_three_of_four': sum(p > max_p95 and r < min_rate for p, r in zip(p95, rate)) >= 3,
                }
            for label, artifact in result['archives'].items():
                assert PERF.sha(ROOT / artifact['archive']) == artifact['sha256']
                assert PERF.sha(ROOT / artifact['receipt']) == artifact['receipt_sha256']
                assert all(PERF.sha(archives[label] / name) == binding['sha256']
                           for name, binding in artifact['elf'].items())
            assert PERF.sha(plan_file) == result['plan_sha256']
            assert PERF.sha(OLDER / 'results.json') == plan['original_results_sha256']
            assert PERF.sha(primary) == result['primary_results_sha256']
            assert PERF.sha(reference) == result['primary_raw_sha256']
            assert PERF.sha(remote) == result['remote_sha256']
            assert PERF.source() == plan['host_source']
            result['exit_code'] = 0
    except BaseException:
        result['error'] = traceback.format_exc()
    finally:
        result['finished_utc'] = PERF.utc()
        result['raw_files_sha256'] = {path.name: PERF.sha(path) for path in sorted(raw.iterdir())}
        with (OUTPUT / 'results.json').open('x') as stream:
            json.dump(result, stream, indent=2, allow_nan=False)
            stream.write('\n')
    if result['error']:
        print(result['error'])
    return result['exit_code']


if __name__ == '__main__':
    raise SystemExit(main())
