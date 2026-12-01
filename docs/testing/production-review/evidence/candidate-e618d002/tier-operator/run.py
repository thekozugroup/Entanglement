import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path('/workspace/Entanglement')
evidence = Path(os.environ['ENTANGLE_CANDIDATE_ROOT'])
driver = evidence.parent / 'candidate-58e8db17/performance/run.py'
spec = importlib.util.spec_from_file_location('release_archive_verifier', driver)
perf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(perf)
receipt = evidence / 'linux-archive.json'
info = json.loads(receipt.read_text())
source = perf.source()
assert source == {'commit': os.environ['ENTANGLE_REVIEW_COMMIT'],
                  'source_id': os.environ['ENTANGLE_REVIEW_SOURCE_ID']}
archive = ROOT / 'target/release-candidate' / source['commit'][:12] / info['name']
binding = {'archive': str(archive.relative_to(ROOT)), 'release_receipt': str(receipt.relative_to(ROOT)),
           'source_commit': source['commit'], 'source_id': source['source_id'],
           'release_receipt_sha256': perf.sha(receipt), 'sha256': info['sha256'], 'blake3': info['blake3'],
           'files_sha256': {name: info['files_sha256'][name] for name in perf.EXECUTABLES}}
script = ROOT / 'scripts/tests/max-tier.py'
script_digest = perf.sha(script)
with tempfile.TemporaryDirectory(prefix='entangle-tier-exact-', dir='/tmp') as tmp:
    binaries = Path(tmp) / 'release'
    archive_facts = perf.verify_archive(binding, binaries)
    print(json.dumps({'verified_archive': archive_facts, 'test_sha256': script_digest}), flush=True)
    code = subprocess.run([sys.executable, '-B', script, '--bin-dir', binaries], cwd=ROOT, check=False).returncode
    assert perf.sha(archive) == binding['sha256'] and perf.sha(receipt) == binding['release_receipt_sha256']
    assert all(perf.sha(binaries / name) == digest for name, digest in binding['files_sha256'].items())
    assert perf.sha(script) == script_digest and perf.source() == source
raise SystemExit(code)
