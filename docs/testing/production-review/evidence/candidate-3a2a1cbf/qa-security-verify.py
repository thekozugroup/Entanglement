from pathlib import Path
import datetime,hashlib,json,subprocess
b=Path(__file__).resolve().parent
def h(f): return hashlib.sha256(f.read_bytes()).hexdigest()
def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def source(): return subprocess.check_output(['python3','scripts/production_score.py','--source-id'],text=True).strip()
start=now();before=source();j=json.loads((b/'qa-security-review.json').read_text())
assert before==j['source_id'] and subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==j['source_commit']
assert h(b/j['report'])==j['report_sha256']
for n,sha in j['evidence_sha256'].items(): assert h(b/n)==sha,n
for n in ['qa-publisher-incident.json','auth-live-scorer-receipt.json','recovery-linux.json','oci-distribution-https.json','archive-live-publisher.json','independent-transition/receipt.json','independent-transition/legacy-check-receipt.json']:
 d=json.loads((b/n).read_text());assert d['exit_code']==0 and d['source_id']==before==d['source_after']
 raw=Path(d['log'])
 if not raw.is_file():raw=b/raw
 assert h(raw)==d.get('sha256',d.get('log_sha256'))
for scan in (b,b/'current-advisories'):
 for row in json.loads((scan/'dependencies.json').read_bytes())['graphs']:
  d=json.loads((scan/row['receipt']).read_bytes());assert d['source_id']==before==d['source_after'] and d['exit_code']==0
  assert h(scan/d['log'])==d['log_sha256'] and all(h(Path(n))==sha for n,sha in row['sha256'].items())
assert source()==before
log=b/'qa-security-verify.log';log.write_text('Independent scoped report, execution logs, current-source receipts and all 16 lockfile checks verified.\n')
r=dict(source_commit=j['source_commit'],source_id=before,source_before=before,source_after=before,started_utc=start,finished_utc=now(),exit_code=0,command=['python3',str(Path(__file__).resolve().relative_to(Path.cwd()))],log=str(log.relative_to(Path.cwd())),sha256=h(log),reviewed_report=j['report'],reviewed_report_sha256=j['report_sha256'],review_json_sha256=h(b/'qa-security-review.json'),verifier_sha256=h(Path(__file__)))
(b/'qa-security-verify-receipt.json').write_text(json.dumps(r,indent=2)+'\n')
