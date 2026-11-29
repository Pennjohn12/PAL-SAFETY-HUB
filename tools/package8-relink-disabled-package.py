"""Local deterministic bound fourth-target capsule. No transfer/execution."""
import ast
import hashlib
from pathlib import Path
import types

REPO=Path(__file__).resolve().parents[1]
REMOTE='/home/jvpanettiere/.pal-p8-corrected-update-8a06902/next-disabled-relink-ee38438'
OUT=REPO/'output/package8-relink-disabled-ee38438'
PURE=(3095,'9211c8b41abd9b0280f1ec7aa5183a9e239f181d76fb450183ef6f2a37d3452a')
BOUND=(5153,'afded4439b5ae5aefb528d080a19924314266ffd5582395526a541c4b4296955')

def require(ok):
    if not ok: raise ValueError('RELINK_PACKAGE_CHECK_FAILED')

def bootstrap_runtime(raw):
    def definitions(name):
        key='tools/'+name; require(key in raw)
        result=types.ModuleType(name); result.__file__=str(ROOT/key)
        exec(compile(raw[key],str(ROOT/key),'exec'),result.__dict__); return result
    contract=definitions('package8-relink-bound-contract.py')
    flow,adapter=contract.runtime()
    base=definitions('package8-sdk14-first-update-run.py')
    upload=definitions('package8-sdk14-source-upload.py')
    transport=definitions('package8-disabled-readback-diagnostic.py'); transport.ROOT=PARENT
    require(adapter.EVIDENCE==ROOT and adapter.ARCHIVE==ARCHIVE and flow.integration.NEXT=='relinkEmployeeIdentityV1')
    return base,flow,upload,transport,adapter

def packaging():
    path=REPO/'tools/package8-revoke-disabled-package.py'; raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()=='f03f16b6ff418e372f49de95a78277f1f8b835c5cfdfbb5fdb9b87ab1c5dcf08')
    predecessor=types.ModuleType('pinned_third_packaging'); predecessor.__file__=str(path)
    exec(compile(raw,str(path),'exec'),predecessor.__dict__)
    p=predecessor.packaging(); original_local=p.local
    text=original_local(p.TEMPLATE,p.TEMPLATE_PIN).decode()
    require(text.count(predecessor.REMOTE)==1); text=text.replace(predecessor.REMOTE,REMOTE)
    tree=ast.parse(text)
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='runtime']
    own=ast.parse(Path(__file__).read_bytes())
    replacements=[n for n in own.body if isinstance(n,ast.FunctionDef) and n.name=='bootstrap_runtime']
    require(len(nodes)==len(replacements)==1)
    replacements[0].name='runtime'; tree.body[tree.body.index(nodes[0])]=replacements[0]
    template=(ast.unparse(ast.fix_missing_locations(tree))+'\n').encode()
    compile(template,'bootstrap.py','exec')
    def local(name,expected):
        if name==p.TEMPLATE:
            require(expected==p.TEMPLATE_PIN); return template
        return original_local(name,expected)
    p.local=local; p.REMOTE=REMOTE; p.OUT=OUT
    p.ADDITIONS={**p.ADDITIONS,'tools/package8-relink-disabled-contract.py':PURE,
        'tools/package8-relink-bound-contract.py':BOUND}
    p.prepare.__defaults__=(OUT,)
    return p

if __name__=='__main__': packaging().prepare()
