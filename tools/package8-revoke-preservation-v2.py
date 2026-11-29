"""Read-only successor: saved ACTIVE Function is not a healthy Run revision.

Historical reader and failed-attempt evidence remain byte-identical. Only the
explicit saved Function-state expectation changes; failed Run/security gates
are mandatory and no build, mutation, retry or acceptance authority is added.
"""
import ast
import hashlib
import os
from pathlib import Path
import stat
import types

PREVIOUS=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902/revoke-preservation-47908aa')
ROOT=PREVIOUS.parent/'revoke-preservation-v2-013bb0c'
READER_PIN=(9942,'90cf024f01596340b5ea7ddfa33c2bafc597c9b43aca957f019bbb5ddd8365c4')


def require(ok):
    if not ok: raise ValueError('PRESERVATION_SUCCESSOR_FAILED')


def successor(raw,path):
    require((len(raw),hashlib.sha256(raw).hexdigest())==READER_PIN)
    m=types.ModuleType('pinned_postfail_preservation'); m.__file__=str(path)
    exec(compile(raw,str(path),'exec'),m.__dict__)
    tree=ast.parse(raw)
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='target_binding']
    require(len(nodes)==1)
    matches=[n for n in ast.walk(nodes[0]) if isinstance(n,ast.Compare)
        and ast.unparse(n)=="value.get('state') == 'FAILED'"]
    require(len(matches)==1)
    matches[0].comparators=[ast.Constant('ACTIVE')]
    exec(compile(ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[])),
        '<exact-saved-active-function-state>', 'exec'),m.__dict__)
    # Keep Function state and failed Run state separate in the bounded receipt.
    original_close=m.close
    def close(*args):
        value=original_close(*args)
        require(value.pop('targetRemainsFailed') is True)
        value['failedRunConditionPreserved']=True
        value['functionStateSameSavedActive']=True
        return value
    m.close=close; m.ROOT=ROOT
    return m


def previous():
    path=PREVIOUS/'reader.py'; require(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd); require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid()
            and stat.S_IMODE(a.st_mode)==0o600 and a.st_size==READER_PIN[0])
        with os.fdopen(fd,'rb',closefd=False) as f: raw=f.read(READER_PIN[0]+1)
        b=os.fstat(fd); require((len(raw),hashlib.sha256(raw).hexdigest())==READER_PIN
            and all(getattr(a,k)==getattr(b,k) for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        return raw
    finally: os.close(fd)


def main():
    try:
        require(Path(__file__)==ROOT/'reader.py')
        module=successor(previous(),ROOT/'reader.py')
    except Exception:
        print('P8_REVOKE_PRESERVATION_RESULT|STOP')
        print('P8_REVOKE_PRESERVATION_STAGE|SUCCESSOR_PIN')
        print('P8_REVOKE_PRESERVATION_COUNTS|CLI=0|HTTP=0')
        return 1
    return module.main()


if __name__=='__main__': raise SystemExit(main())
