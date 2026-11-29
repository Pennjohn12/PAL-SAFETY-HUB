"""Local-only seventh capsule, preserves predecessor graph and old artifacts."""
import ast
import hashlib
from pathlib import Path
import types

REPO=Path(__file__).resolve().parents[1]
REMOTE='/home/jvpanettiere/.pal-p8-corrected-update-8a06902/next-disabled-field-2386802'
OUT=REPO/'output/package8-field-disabled-2386802'
CONTRACT=(7632,'df5f01da21f56e8612aea5685ddf6516ebc22421181db32e19501c78e22bfa7b')

def require(ok):
    if not ok: raise ValueError('FIELD_PACKAGE_CHECK_FAILED')

def bootstrap_runtime(raw):
    def definitions(name):
        key='tools/'+name; require(key in raw)
        result=types.ModuleType(name); result.__file__=str(ROOT/key)
        exec(compile(raw[key],str(ROOT/key),'exec'),result.__dict__); return result
    contract=definitions('package8-field-disabled-contract.py')
    flow,adapter=contract.runtime()
    base=definitions('package8-sdk14-first-update-run.py')
    upload=definitions('package8-sdk14-source-upload.py')
    transport=definitions('package8-disabled-readback-diagnostic.py'); transport.ROOT=PARENT
    require(adapter.EVIDENCE==ROOT and adapter.ARCHIVE==ARCHIVE and flow.integration.NEXT=='submitLinkedEmployeeFieldFormV2')
    return base,flow,upload,transport,adapter

def packaging():
    path=REPO/'tools/package8-center-disabled-package.py'; raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()=='1e1c6a1832e4390e760bdcdb869deea732ab52acdcd8bd4fcdee636da725e12a')
    old=types.ModuleType('pinned_sixth_packaging'); old.__file__=str(path)
    exec(compile(raw,str(path),'exec'),old.__dict__)
    p=old.packaging(); original_local=p.local
    text=original_local(p.TEMPLATE,p.TEMPLATE_PIN).decode()
    require(text.count(old.REMOTE)==1); text=text.replace(old.REMOTE,REMOTE)
    tree=ast.parse(text); own=ast.parse(Path(__file__).read_bytes())
    runtime=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='runtime']
    new=[n for n in own.body if isinstance(n,ast.FunctionDef) and n.name=='bootstrap_runtime']
    routes=[n for n in ast.walk(tree) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='routes' for t in n.targets)]
    require(len(runtime)==len(new)==len(routes)==1 and isinstance(routes[0].value,ast.Set))
    routes[0].value.elts.extend([ast.Constant('preserveSixthRun'),ast.Constant('preserveSixthPolicy')])
    new[0].name='runtime'; tree.body[tree.body.index(runtime[0])]=new[0]
    template=(ast.unparse(ast.fix_missing_locations(tree))+'\n').encode(); compile(template,'bootstrap.py','exec')
    def local(name,expected):
        if name==p.TEMPLATE:
            require(expected==p.TEMPLATE_PIN); return template
        return original_local(name,expected)
    p.local=local; p.REMOTE=REMOTE; p.OUT=OUT
    p.ADDITIONS={**p.ADDITIONS,'tools/package8-field-disabled-contract.py':CONTRACT}
    p.prepare.__defaults__=(OUT,)
    return p

if __name__=='__main__': packaging().prepare()
