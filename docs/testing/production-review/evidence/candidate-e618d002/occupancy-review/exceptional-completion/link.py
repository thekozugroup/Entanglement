import json,subprocess,sys
from pathlib import Path
root=Path('/workspace/Entanglement/target/debug')
fp=root/'.fingerprint'
def dep_entries(path):return {name:n.to_bytes(8,'little').hex() for _,name,_,n in json.loads(path.read_bytes())['deps']}
def artifact(name,expected):
    match,=[p for p in fp.glob('*/lib-'+name) if p.read_text()==expected]
    return match
graph=dep_entries(fp/'entangle-scheduler-e3638ca69b8271bc/test-integration-test-remote_dispatch.json')
runtime=artifact('entangle_runtime',graph['entangle_runtime'])
graph.update(dep_entries(runtime.with_name(runtime.name+'.json')))
d=root/'deps'
args=['rustc','--edition=2021','-C','debuginfo=0','-C','codegen-units=1','-L',f'dependency={d}','cancel_timeout.rs','-o','cancel_timeout']
for name in ['entangle_host','entangle_runtime','entangle_signing','tokio','toml','tempfile']:
    f=artifact(name,graph[name])
    lib=d/('lib'+name+'-'+f.parent.name.rsplit('-',1)[1]+'.rlib')
    args.extend(['--extern',name+'='+str(lib)])
print(args,flush=True)
subprocess.run(args,check=True)
