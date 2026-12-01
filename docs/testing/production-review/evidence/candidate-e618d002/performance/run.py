#!/usr/bin/env python3
"""Replay the preregistered seven signed routes on two exact Linux archives."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback


OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[5]
TARGET = 'x86_64-unknown-linux-gnu'
EXECUTABLES = ('entangle', 'entangled')
B3SUM = Path('/tmp/entangle-release-followup/tools/b3sum')
GREET = re.compile(
    r'^(local|remote) concurrency=(\d+) requests=(\d+) '
    r'p50_ms=([\d.]+) p95_ms=([\d.]+) requests_per_s=([\d.]+)$', re.MULTILINE
)
BUILDS = {'cargo', 'rustc', 'clang', 'cc1', 'cc1plus', 'ld.lld', 'lld', 'gcc', 'ctest',
          'wasm-tools', 'docker-buildx', 'ninja', 'make', 'apt-get', 'dpkg', 'qemu-aarch64'}
ENV = {**{k: v for k, v in os.environ.items() if not k.startswith('ENTANGLE_')}, 'LC_ALL': 'C'}


def utc():
    return datetime.now(timezone.utc).isoformat()


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def command(argv):
    return subprocess.check_output(argv, cwd=ROOT, env=ENV, text=True, timeout=30).strip()


def source():
    return {'commit': command(['git', 'rev-parse', 'HEAD']),
            'source_id': command([sys.executable, '-B', 'scripts/production_score.py', '--source-id'])}


def elf_requirements(binary):
    versions = command(['readelf', '--wide', '--version-info', binary]).split('Version needs section ')[1]
    numeric = re.findall(r'Name:\s+GLIBC_(\d+(?:\.\d+)+)\b', versions)
    return max(numeric, key=lambda name: tuple(map(int, name.split('.'))))


def verify_archive(spec, destination):
    archive = ROOT / spec['archive']
    receipt = ROOT / spec['release_receipt']
    receipt_sha = sha(receipt)
    info = json.loads(receipt.read_text())
    assert info['source_commit'] == spec['source_commit']
    assert info['source_before'] == info['source_after'] == info['source_id'] == spec['source_id']
    assert info['name'] == archive.name and info['size'] == archive.stat().st_size
    if 'release_receipt_sha256' in spec:
        assert receipt_sha == spec['release_receipt_sha256']
        for key in ('sha256', 'blake3', 'files_sha256'):
            value = info[key] if key != 'files_sha256' else {n: info[key][n] for n in EXECUTABLES}
            assert value == spec[key], key
    else:
        assert info['exit_code'] == info['build_command_exit'] == 0 and info['official_host_gate']
        assert Path(info['archive_path']).resolve(strict=True) == archive
    digest = sha(archive)
    blake3 = command([B3SUM, '--no-names', archive])
    assert digest == info['sha256'] and blake3 == info['blake3']
    for suffix, checksum in [('sha256', digest), ('b3', blake3)]:
        assert archive.with_name(archive.name + '.' + suffix).read_text().split() == [checksum, archive.name]
    destination.mkdir()
    members = {f'entanglement-v0.1.0-{TARGET}/{name}': name for name in EXECUTABLES}
    with tarfile.open(archive, 'r|gz') as t:
        for member in t:
            name = members.get(member.name)
            if name is not None:
                assert member.isfile() and member.mode == 0o755 and 0 < member.size < 256 * 1024**2
                with t.extractfile(member) as content, (destination / name).open('xb') as stream:
                    shutil.copyfileobj(content, stream)
                (destination / name).chmod(0o500)
    facts = {'archive': spec['archive'], 'sha256': digest, 'blake3': blake3,
             'receipt': spec['release_receipt'], 'receipt_sha256': receipt_sha,
             'source': {'commit': spec['source_commit'], 'source_id': spec['source_id']}, 'elf': {}}
    for name in EXECUTABLES:
        path = destination / name
        checksum = sha(path)
        assert checksum == info['files_sha256'][name]
        max_glibc = elf_requirements(path)
        assert 'Advanced Micro Devices X86-64' in command(['readelf', '--wide', '--file-header', path])
        if 'glibc' in info:
            assert max_glibc == info['glibc'][name]['maximum_required_glibc']
        else:
            assert max_glibc == '2.39'
        version = command([path, '--version'])
        assert version.splitlines()[0].startswith(name + ' 0.1.0')
        facts['elf'][name] = {'sha256': checksum, 'max_required_glibc': max_glibc, 'version': version}
    return facts


def verify_inputs(plan):
    image, greeting = plan['image'], plan['greeting']
    files = {**greeting['source_sha256'], greeting['driver']: greeting['driver_sha256'],
             image['wasm']: image['wasm_sha256'], image['jpg']: image['source_sha256'],
             image['script']: image['script_sha256']}
    for name, expected in files.items():
        assert sha(ROOT / name) == expected, name
    actual_pillow = command([ROOT / image['python'], '-B', '-c', 'from PIL import __version__; print(__version__)'])
    assert actual_pillow == image['pillow_version']
    return files


def cgroup_usage():
    return {key: int(value) for key, value in (
        line.split() for line in Path('/sys/fs/cgroup/cpu.stat').read_text().splitlines())}


def processes():
    sample = {}
    for path in Path('/proc').glob('[0-9]*/stat'):
        try:
            raw = path.read_text()
            end = raw.rindex(')')
            fields = raw[end + 2:].split()
            if fields[0] != 'Z':
                name = raw[raw.index('(') + 1:end]
                sample[int(path.parent.name)] = (name, int(fields[11]) + int(fields[12]))
        except (OSError, UnicodeError, ValueError):
            continue
    return sample


def monitor(stop, readings):
    ticks = os.sysconf('SC_CLK_TCK')
    then = time.monotonic()
    previous = processes()
    while not stop.wait(0.5):
        now, current = time.monotonic(), processes()
        active = []
        for pid, (name, elapsed) in current.items():
            cores = (elapsed - previous.get(pid, (name, 0))[1]) / ticks / (now - then)
            if cores > 0.04:
                active.append({'comm': name, 'pid': pid, 'cores': round(cores, 3)})
        active.sort(key=lambda row: row['cores'], reverse=True)
        readings.append({'utc': utc(), 'cgroup': cgroup_usage(), 'top_processes': active[:12],
                         'active_builds': [row for row in active if row['comm'] in BUILDS]})
        then, previous = now, current


def run_arm(command_args, env, arm, base, deadline, timeout):
    arm.update(command=[os.fspath(value) for value in command_args], started_utc=utc(), exit_code=None)
    log = base / arm['log']
    with log.open('xb') as stream:
        proc = subprocess.Popen(command_args, env=env, cwd=ROOT, stdout=stream,
                                stderr=subprocess.STDOUT, start_new_session=True)
        try:
            arm['exit_code'] = proc.wait(timeout=min(timeout, max(0.01, deadline - time.monotonic())))
        except BaseException:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            arm['exit_code'] = proc.returncode
            raise
        finally:
            arm['finished_utc'] = utc()
    return log.read_text()


def greeting_metrics(log, expected):
    rows = {}
    for route, concurrency, count, p50, p95, rate in GREET.findall(log):
        key = f'{route} / {concurrency}'
        assert key in expected['routes'] and key not in rows
        assert int(count) == expected['requests_per_route']
        values = tuple(map(float, [p50, p95, rate]))
        assert 0 < values[0] <= values[1] and 0 < values[2] and all(map(math.isfinite, values))
        rows[key] = dict(zip(('p50_ms', 'p95_ms', 'rate'), values))
    assert set(rows) == set(expected['routes']), 'missing greeting route'
    assert len(re.findall(r'^test result: ok\. 1 passed; 0 failed; 0 ignored;', log, re.MULTILINE)) == 1
    return rows


def verify_image(data, plan, daemon_hash):
    assert data['images'] == plan['images_per_batch'] and data['concurrency'] == plan['clients']
    assert data['daemon_sha256'] == daemon_hash and not data['worker_cpu_affinity']
    for key in ('source_sha256', 'wasm_sha256', 'input_sha256', 'png_digest_list_sha256', 'pillow_version'):
        assert data[key] == plan[key], key
    expected_order = [route for group in plan['route_order_by_trial'] for route in group]
    assert [row['route'] for row in data['trials']] == expected_order
    expected_single_worker = set(data['trials'][0]['workers'])
    expected_all_workers = set(data['trials'][2]['workers'])
    assert len(expected_single_worker) == 1 and len(expected_all_workers) == 3
    assert expected_single_worker < expected_all_workers
    for row in data['trials']:
        assert len(row['latency_ms_by_input']) == plan['images_per_batch']
        assert set(row['workers']) == (expected_all_workers if row['route'] == 'three_remote' else expected_single_worker)
        assert sum(row['workers'].values()) == plan['images_per_batch']
        assert all(re.fullmatch(r'[0-9a-f]{32}', peer) for peer in row['workers'])
        assert 0.0 <= row['max_channel_mae'] <= 3.0 and row['png_bytes'] > 0
        assert 0 < row['p50_ms'] <= row['p95_ms'] and 0 < row['images_s']


def compare(rows, limits, units):
    result = {}
    for version, trials in rows.items():
        assert len(trials) == 3
        result[version] = {'trials': trials, 'median': {metric: statistics.median(t[metric] for t in trials)
                                                        for metric in ('p50_ms', 'p95_ms', 'rate')}}
    a, b = (result[version]['median'] for version in ('A', 'B'))
    latency, rate = b['p95_ms'] / a['p95_ms'], b['rate'] / a['rate']
    result.update(rate_units=units, p95_ratio=latency, throughput_ratio=rate,
                  meets_both_limits=(latency <= limits['p95_candidate_over_comparator_max']
                                     and rate >= limits['throughput_candidate_over_comparator_min']))
    return result


def timing(plan, result, dirs, raw):
    deadline = time.monotonic() + 300
    result.update(greeting=[], images=[], cpu_samples=[], cpu_before=cgroup_usage(), timing_started_utc=utc())
    stop = threading.Event()
    observer = threading.Thread(target=monitor, args=(stop, result['cpu_samples']))
    observer.start()
    try:
        greeting = plan['greeting']
        for pair, ordering in enumerate(greeting['order'], start=1):
            for label in ordering:
                arm = {'pair': pair, 'release': label, 'log': f'greeting-{pair}-{label}.log'}
                result['greeting'].append(arm)
                args = [greeting['driver'], 'benchmark::measure_dispatch', '--exact', '--ignored', '--nocapture']
                stdout = run_arm(args, {**ENV, 'ENTANGLE_BENCH_DAEMON': str(dirs[label] / 'entangled')},
                                 arm, raw, deadline, 90)
                assert arm['exit_code'] == 0
                arm['metrics'] = greeting_metrics(stdout, greeting)
                arm['cold'] = next(line for line in stdout.splitlines() if line.startswith('first package_load_ms='))
        image = plan['image']
        for label in image['order']:
            arm = {'release': label, 'log': f'image-{label}.log', 'results': f'image-{label}.json'}
            result['images'].append(arm)
            args = [ROOT / image['python'], '-B', image['script'], '--bin-dir', dirs[label], '--wasm',
                    image['wasm'], '--image', image['jpg'], '--results', raw / arm['results']]
            run_arm(args, ENV, arm, raw, deadline, 120)
            assert arm['exit_code'] in (0, 2)
            data = json.loads((raw / arm['results']).read_text())
            assert (arm['exit_code'] == 0) == data['throughput_target_met']
            verify_image(data, image, result['archives'][label]['elf']['entangled']['sha256'])
            arm['data'] = data
        stats = {}
        for route in greeting['routes']:
            stats[route] = compare({label: [arm['metrics'][route] for arm in result['greeting'] if arm['release'] == label]
                                    for label in dirs}, plan['judgment'], 'requests/s')
        for route in ('local', 'one_remote', 'three_remote'):
            rows = {arm['release']: [dict(p50_ms=row['p50_ms'], p95_ms=row['p95_ms'], rate=row['images_s'])
                                     for row in arm['data']['trials'] if row['route'] == route] for arm in result['images']}
            stats['image ' + route] = compare(rows, plan['judgment'], 'images/s')
        result['comparisons'] = stats
    finally:
        stop.set()
        observer.join()
        result.update(cpu_after=cgroup_usage(), timing_finished_utc=utc())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--preflight', action='store_true', help='check known baseline archive and fixtures, no benchmark')
    args = parser.parse_args()
    plan_file = OUT / 'preregistration.json'
    plan = json.loads(plan_file.read_text())
    expected = {'commit': plan['archives']['B']['source_commit'], 'source_id': plan['archives']['B']['source_id']}
    before = source()
    assert before == expected
    bindings = verify_inputs(plan)
    labels = ('A',) if args.preflight else ('A', 'B')
    with tempfile.TemporaryDirectory(prefix='entangle-4b04-perf-', dir='/tmp') as temporary:
        dirs = {label: Path(temporary) / label for label in labels}
        if args.preflight:
            print(json.dumps(verify_archive(plan['archives']['A'], dirs['A']), indent=2))
            return
        raw = OUT / 'first-series'
        raw.mkdir(exist_ok=False)
        result = {'plan_sha256': sha(plan_file), 'runner_sha256': sha(Path(__file__)), 'source_before': before,
                  'started_utc': utc(), 'command': [sys.executable, '-B', str(Path(__file__))],
                  'exit_code': 1, 'archives': {}, 'fixture_sha256': bindings, 'error': None}
        try:
            for label in labels:
                result['archives'][label] = verify_archive(plan['archives'][label], dirs[label])
            result['same_elf_bytes'] = {name: result['archives']['A']['elf'][name]['sha256'] ==
                                        result['archives']['B']['elf'][name]['sha256'] for name in EXECUTABLES}
            result['same_archive_bytes'] = result['archives']['A']['sha256'] == result['archives']['B']['sha256']
            os_name = platform.freedesktop_os_release()['PRETTY_NAME']
            gnu_libc = command(['getconf', 'GNU_LIBC_VERSION'])
            assert platform.machine() == 'x86_64' and 'Debian GNU/Linux 13' in os_name and gnu_libc == 'glibc 2.41'
            result['host'] = {'os': os_name, 'kernel': platform.release(), 'libc': gnu_libc,
                              'cpu_model': next(line.split(':', 1)[1].strip() for line in
                                                Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')),
                              'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
                              'cpu_affinity': sorted(os.sched_getaffinity(0)), 'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip()}
            timing(plan, result, dirs, raw)
            result['detected_active_builds'] = dict(sorted(Counter(
                row['comm'] for sample in result['cpu_samples'] for row in sample['active_builds']).items()))
            assert not result['detected_active_builds'], 'timed window contained a CPU-active compiler or provisioning process'
            for label, artifact in result['archives'].items():
                assert sha(ROOT / artifact['archive']) == artifact['sha256']
                assert sha(ROOT / artifact['receipt']) == artifact['receipt_sha256']
                assert all(sha(dirs[label] / key) == info['sha256'] for key, info in artifact['elf'].items())
            for name, expected_hash in bindings.items():
                assert sha(ROOT / name) == expected_hash, name
            assert result['plan_sha256'] == sha(plan_file)
            assert before == source()
            result['exit_code'] = 0
        except BaseException:
            result['error'] = traceback.format_exc()
        finally:
            result.update(finished_utc=utc(), source_after=source(),
                          raw_files_sha256={str(p.relative_to(ROOT)): sha(p) for p in sorted(raw.iterdir()) if p.is_file()})
            (OUT / 'results.json').write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')
        if result['error']:
            print(result['error'], file=sys.stderr)
        return result['exit_code']


if __name__ == '__main__':
    raise SystemExit(main())
