from pathlib import Path
import hashlib, json, os, re, subprocess, tomllib
from concurrent.futures import ThreadPoolExecutor
root=Path(__file__).parent;plan=json.loads((root/'plan.json').read_bytes())
def run(args,cwd=None):return subprocess.run(args,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=120,env={**os.environ,'GIT_TERMINAL_PROMPT':'0'})
def survey(repo):
    dst=root/repo.replace('/','--'); result={'repository':repo}; url='https://github.com/'+repo+'.git'
    r=run(['git','clone','--quiet','--bare','--depth',str(plan['depth']),url,str(dst)])
    result['clone_exit']=r.returncode
    if r.returncode:result['diagnostic']=r.stderr[:450];return result
    def git(*args):return run(['git',*args],dst)
    result['ref']=git('rev-parse','HEAD').stdout.strip();result['history_count']=int(git('rev-list','--all','--count').stdout)
    text=git('show','HEAD:Cargo.toml').stdout
    result['members']=tomllib.loads(text).get('workspace',{}).get('members',[])
    result['signals']=git('log','--all','--regexp-ignore-case','--extended-regexp','--grep='+'|'.join(plan['signals']),'--format=%H %s').stdout.strip().splitlines()[:16]
    result['other_test_fixes']=git('log','--all','--regexp-ignore-case','--extended-regexp','--grep=test.*(race|order|determin|precision|clock)|(random|order|race|time).*test','--format=%H %s').stdout.strip().splitlines()[:16]
    return result
with ThreadPoolExecutor(max_workers=2) as pool:reports=list(pool.map(survey,plan['repositories']))
(root/'results.json').write_text(json.dumps(reports,indent=2)+'\n');
for r in reports:print(r['repository'],r['clone_exit'],len(r.get('members',[])),r.get('signals',[])[:4],r.get('other_test_fixes',[])[:3])
