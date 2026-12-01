"""Compare recorded compiler commands, distribution and module sections."""
import hashlib,json,subprocess,zipfile
from pathlib import Path
here=Path(__file__).resolve().parent
root=Path.cwd()
evidence=here.parents[2]
old=evidence/'candidate-58e8db17'
new=evidence/'candidate-e618d002'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def readleb(data,pos):
    value,shift=0,0
    while True:
        octet=data[pos];pos+=1;value|=(octet&127)<<shift
        if octet<128:return value,pos
        shift+=7
def sections(data):
    pos=8; rows=[]
    while pos<len(data):
        tag=data[pos];size,start=readleb(data,pos+1)
        rows.append([tag,size,hashlib.sha256(data[start:start+size]).hexdigest()])
        pos=start+size
    return rows
receipts=[json.loads((p/'python-guest-build.json').read_bytes()) for p in (old,new)]
commands=[r['command'] for r in receipts]
inputs=[Path(c[-1]) for c in commands]
repeat=inputs[1].with_name('independent-repeat.wasm')
inputs.append(repeat)
wheel=next(Path('/tmp/entangle-58e8-python-component').glob('*.whl'))
with zipfile.ZipFile(wheel) as z:
    pycompiler={}
    for name in ['componentize_py/__init__.py','componentize_py/componentize_py.abi3.so']:
        installed=next(Path('/tmp/entangle-58e8-python-component/venv/lib').glob('python*/site-packages/'+name))
        digest=hashlib.sha256(z.read(name)).hexdigest()
        assert digest==sha(installed)
        pycompiler[name]=digest
changed=lambda a,b:[i for i,(x,y) in enumerate(zip(a,b,strict=True)) if x!=y]
sets=[sections(p.read_bytes()) for p in inputs]
source_files={}
for name in ['sensor.py','entangle.toml']:
    assert sha(old/'python-component'/name)==sha(new/'python-component'/name)
    source_files[name]=sha(new/'python-component'/name)
assert not subprocess.check_output(['git','diff',receipts[0].get('source_commit','58e8db17'),receipts[1]['source_commit'],'--','crates/entangle-wit/wit'])
record=dict(wit_git_tree=subprocess.check_output(['git','rev-parse','HEAD:crates/entangle-wit/wit'],text=True).strip(),source_files_sha256=source_files,compiler_wheel_sha256=sha(wheel),installed_compiler_matches_wheel_sha256=pycompiler,cli_launcher_sha256=sha(Path(commands[0][0])),commands=commands+[commands[1][:-1]+[str(repeat)]],artifacts=[{'path':str(p),'size':p.stat().st_size,'sha256':sha(p)} for p in inputs],changed_top_level_module_indexes_old_current=changed(sets[0],sets[1]),changed_top_level_module_indexes_current_repeat=changed(sets[1],sets[2]),sections=[len(x) for x in sets],scope='Same current compiler installation and command options; per-candidate search/output paths differ across candidates. The old wheel digest is from its recorded provenance. The old installation was not separately binary-hashed at compile time. The current repeat uses the same search directory and a different output filename.')
with (here/'result.json').open('x') as f:json.dump(record,f,indent=2)
