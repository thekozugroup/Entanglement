#!/usr/bin/env python3
"""Run the fixed supplemental remote single-client greeting diagnostic."""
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
OLDER = OUTPUT.parent.parent / 'candidate-4b04e367' / 'performance'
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
        arm['cpu_delta'] = {key: arm['cpu_after'][key] - value for key, value in arm['cpu_before'].items()}
        assert arm['exit_code'] == 0
        arm['metrics'] = PERF.greeting_metrics(stdout, greeting)
    route = plan['primary_route']
    if pair['kind'] == 'cross_archive':
        by_release = {arm['release']: arm['metrics'][route] for arm in arms}
        row['p95_B_over_A'] = by_release['B']['p95_ms'] / by_release['A']['p95_ms']
        row['throughput_B_over_A'] = by_release['B']['rate'] / by_release['A']['rate']
    else:
        first, second = (arm['metrics'][route]['p95_ms'] for arm in arms)
        row['p95_larger_over_smaller'] = max(first, second) / min(first, second)


def main():
    plan_file = OUTPUT / 'preregistration.json'
    plan = json.loads(plan_file.read_text())
    primary = OUTPUT.parent / 'performance' / 'results.json'
    reference = OUTPUT.parent / 'raw-batch' / 'result.json'
    assert primary.is_file() and reference.is_file()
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
        'primary_raw_sha256': PERF.sha(reference), 'archives': {}, 'pairs': [],
        'cpu_samples': [], 'exit_code': 1, 'error': None,
    }
    try:
        with tempfile.TemporaryDirectory(prefix='entangle-remote-single-', dir='/tmp') as scratch:
            archives = {label: Path(scratch) / label for label in plan['archives']}
            for label, destination in archives.items():
                result['archives'][label] = PERF.verify_archive(plan['archives'][label], destination)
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
            cross_ratios = [pair['p95_B_over_A'] for pair in result['pairs'] if pair['kind'] == 'cross_archive']
            repeat_ratios = [pair['p95_larger_over_smaller'] for pair in result['pairs'] if pair['kind'] != 'cross_archive']
            threshold = plan['p95_B_over_A_max']
            result['remote_single_diagnostic'] = {
                'p95_cross_ratios': cross_ratios, 'p95_repeat_spreads': repeat_ratios,
                'median_cross_ratio': statistics.median(cross_ratios),
                'cross_pairs_over_threshold': sum(ratio > threshold for ratio in cross_ratios),
                'exceeds_threshold_in_at_least_three_of_four': sum(ratio > threshold for ratio in cross_ratios) >= 3,
                'largest_repeat_spread': max(repeat_ratios),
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
