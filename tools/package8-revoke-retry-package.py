"""Deterministic local one-target retry packaging; no transfer/cloud execution."""
import ast
import hashlib
from pathlib import Path
import types

REPO=Path(__file__).resolve().parents[1]
REMOTE='/home/jvpanettiere/.pal-p8-corrected-update-8a06902/revoke-retry-d81de70'
OUT=REPO/'output/package8-revoke-retry-d81de70'
CONTRACT=(9936,'d998a38e4b558f06803e34208fb7b9ce2303162b3c20e99dee7f40459546ee19')


def require(ok):
    if not ok: raise ValueError('RETRY_PACKAGE_FAILED')


def packaging():
    path=REPO/'tools/package8-revoke-disabled-package.py'; raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()=='f03f16b6ff418e372f49de95a78277f1f8b835c5cfdfbb5fdb9b87ab1c5dcf08')
    old=types.ModuleType('original_revoke_packaging'); old.__file__=str(path)
    exec(compile(raw,str(path),'exec'),old.__dict__)
    p=old.packaging(); original_local=p.local
    template=original_local(p.TEMPLATE,p.TEMPLATE_PIN).decode()
    require(template.count(old.REMOTE)==1); template=template.replace(old.REMOTE,REMOTE)
    tree=ast.parse(template)
    nodes=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name)
        and n.func.id=='definitions' and len(n.args)==1 and isinstance(n.args[0],ast.Constant)
        and n.args[0].value=='package8-revoke-disabled-contract.py']
    require(len(nodes)==1); nodes[0].args=[ast.Constant('package8-revoke-retry-contract.py')]
    template=(ast.unparse(ast.fix_missing_locations(tree))+'\n').encode()
    compile(template,'bootstrap.py','exec')
    def local(name,expected):
        if name==p.TEMPLATE:
            require(expected==p.TEMPLATE_PIN); return template
        return original_local(name,expected)
    p.local=local; p.OUT=OUT; p.REMOTE=REMOTE
    p.ADDITIONS={**p.ADDITIONS,'tools/package8-revoke-retry-contract.py':CONTRACT}
    p.prepare.__defaults__=(OUT,)
    return p


if __name__=='__main__': packaging().prepare()
