"""Prepare fifth-target capsule locally; no transfer, credentials or build."""
import ast
import hashlib
from pathlib import Path
import types

REPO=Path(__file__).resolve().parents[1]
REMOTE='/home/jvpanettiere/.pal-p8-corrected-update-8a06902/next-disabled-resume-9f215b3-r02'
OUT=REPO/'output/package8-resume-disabled-9f215b3-r02'
CONTRACT=(10453,'8d8804562a0d9b5f2b16967bca11252e002f6fe3b16117612b79d38204ce2c0b')
CORE=(13750,'1f28774b16aa6515358e5d71239ef44b95475acfada6c5ac636834025ed520cd')

def require(ok):
    if not ok: raise ValueError('RESUME_PACKAGE_CHECK_FAILED')

def bootstrap_runtime(raw):
    def definitions(name):
        key='tools/'+name; require(key in raw)
        result=types.ModuleType(name); result.__file__=str(ROOT/key)
        exec(compile(raw[key],str(ROOT/key),'exec'),result.__dict__); return result
    contract=definitions('package8-resume-disabled-contract.py')
    flow,adapter=contract.runtime()
    base=definitions('package8-sdk14-first-update-run.py')
    upload=definitions('package8-sdk14-source-upload.py')
    transport=definitions('package8-disabled-readback-diagnostic.py'); transport.ROOT=PARENT
    require(adapter.EVIDENCE==ROOT and adapter.ARCHIVE==ARCHIVE and flow.integration.NEXT=='resumeMyEmployeeLinkOperationV1')
    return base,flow,upload,transport,adapter

def packaging():
    path=REPO/'tools/package8-relink-disabled-package.py'; raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()=='b43a220a72c6a8f3f320efa73ca85686096df2734a681bea95cea945d945e193')
    old=types.ModuleType('pinned_fourth_packaging'); old.__file__=str(path)
    exec(compile(raw,str(path),'exec'),old.__dict__)
    p=old.packaging(); original_local=p.local
    text=original_local(p.TEMPLATE,p.TEMPLATE_PIN).decode()
    require(text.count(old.REMOTE)==1); text=text.replace(old.REMOTE,REMOTE)
    tree=ast.parse(text)
    runtime=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='runtime']
    own=ast.parse(Path(__file__).read_bytes())
    new=[n for n in own.body if isinstance(n,ast.FunctionDef) and n.name=='bootstrap_runtime']
    routes=[n for n in ast.walk(tree) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='routes' for t in n.targets)]
    require(len(runtime)==len(new)==len(routes)==1 and isinstance(routes[0].value,ast.Set))
    routes[0].value.elts.extend([ast.Constant('preserveFourthRun'),ast.Constant('preserveFourthPolicy')])
    new[0].name='runtime'; tree.body[tree.body.index(runtime[0])]=new[0]
    template=(ast.unparse(ast.fix_missing_locations(tree))+'\n').encode()
    compile(template,'bootstrap.py','exec')
    def local(name,expected):
        if name==p.TEMPLATE:
            require(expected==p.TEMPLATE_PIN); return template
        return original_local(name,expected)
    p.local=local; p.REMOTE=REMOTE; p.OUT=OUT
    p.ADDITIONS={**p.ADDITIONS,'tools/package8-resume-disabled-contract.py':CONTRACT,
        'tools/package8-next-preservation-read.py':CORE}
    p.prepare.__defaults__=(OUT,)
    return p

if __name__=='__main__': packaging().prepare()
