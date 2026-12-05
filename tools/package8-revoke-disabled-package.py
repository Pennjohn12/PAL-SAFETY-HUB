"""Deterministic local successor capsule. No transfer or cloud invocation."""
import ast
import hashlib
from pathlib import Path
import sys
import types

REPO=Path(__file__).resolve().parents[1]
REMOTE='/home/jvpanettiere/.pal-p8-corrected-update-8a06902/next-disabled-revoke-20261022-v1'
OUT=REPO/'output/package8-revoke-disabled-capsule-20261022-v1'
CONTRACT=(6334,'13521332695920fb5f8d8a0c5255e3e987263b247209feb0537428f8a66457b0')


def require(ok):
    if not ok: raise ValueError('REVOKE_PACKAGE_CHECK_FAILED')


def bootstrap_runtime(raw):
    def definitions(name):
        key='tools/'+name; require(key in raw)
        result=types.ModuleType(name); result.__file__=str(ROOT/key)
        exec(compile(raw[key],str(ROOT/key),'exec'),result.__dict__); return result
    contract=definitions('package8-revoke-disabled-contract.py')
    flow,adapter=contract.runtime()
    base=definitions('package8-sdk14-first-update-run.py')
    upload=definitions('package8-sdk14-source-upload.py')
    transport=definitions('package8-disabled-readback-diagnostic.py'); transport.ROOT=PARENT
    require(adapter.EVIDENCE==ROOT and adapter.ARCHIVE==ARCHIVE
            and flow.integration.NEXT=='revokeEmployeeLinkV1')
    return base,flow,upload,transport,adapter


def packaging():
    path=REPO/'tools/package8-next-disabled-package.py'; raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==PACKAGE_SHA)
    old=types.ModuleType('reviewed_next_packaging'); old.__file__=str(path)
    exec(compile(raw,str(path),'exec'),old.__dict__)
    original_local=old.local
    template=original_local(old.TEMPLATE,old.TEMPLATE_PIN).decode('utf-8')
    previous='/home/jvpanettiere/.pal-p8-corrected-update-8a06902/next-disabled-approve-5e40012-v2'
    require(template.count(previous)==1)
    template=template.replace(previous,REMOTE)
    tree=ast.parse(template)
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='runtime']
    require(len(nodes)==1)
    replacement=ast.parse(Path(__file__).read_bytes())
    runtime=[n for n in replacement.body if isinstance(n,ast.FunctionDef) and n.name=='bootstrap_runtime']
    require(len(runtime)==1); runtime[0].name='runtime'
    tree.body[tree.body.index(nodes[0])]=runtime[0]
    template=(ast.unparse(ast.fix_missing_locations(tree))+'\n').encode('utf-8')
    compile(template,'bootstrap.py','exec')
    result=types.ModuleType('revoke_packaging'); result.__dict__.update(old.__dict__)
    result.REMOTE=REMOTE; result.OUT=OUT
    result.ADDITIONS={**old.ADDITIONS,
        'tools/package8-revoke-disabled-contract.py':CONTRACT,
        'tools/package8-next-results-recheck.py':(11329,'14624de510a2ae28688ac0d720c825e70fc340151cdc22b3ffb4042a9c5a746b')}

    def local(name,expected):
        if name==old.TEMPLATE:
            require(expected==old.TEMPLATE_PIN)
            return template
        return original_local(name,expected)

    for name in ('dependencies','decode','bundle','transfer','prepare'):
        fn=getattr(old,name)
        result.__dict__[name]=types.FunctionType(fn.__code__,result.__dict__,name,fn.__defaults__)
    result.local=local
    # The inherited prepare default points at an old evidence folder. Never use it.
    result.prepare.__defaults__=(OUT,)
    return result


PACKAGE_SHA='e1877638af8f5fb3ba70c10c2e8c12780eb73a53e682dbca6707251d521dd2ba'

if __name__=='__main__':
    require(sys.argv[1:]==['--prepare-local'])
    packaging().prepare()
