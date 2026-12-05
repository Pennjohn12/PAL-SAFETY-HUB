"""Local two-file saved-binding transfer/invocation preparation. No execution."""
import hashlib
from pathlib import Path
import types

REPO=Path(__file__).resolve().parents[1]
NAME='relink-saved-binding-5ee98f1'
OUT=REPO/'output'/('package8-'+NAME)
PINS={
    'summary.py':('tools/package8-relink-saved-binding.py',6456,'5f4022b7ad0baa34d58bf01af9cac273cd1bbf56841a8f18a4d3b0b170068868'),
    'relink-contract.py':('tools/package8-relink-disabled-contract.py',3095,'9211c8b41abd9b0280f1ec7aa5183a9e239f181d76fb450183ef6f2a37d3452a')}

def require(ok):
    if not ok: raise ValueError('SAVED_PACKAGE_CHECK_FAILED')

def prepare():
    path=REPO/'tools/package8-revoke-preservation-transfer.py'; raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()=='2db7ec38a8ce69bdf133cac8da2a0c591fa9908748277eef037beea86336ad2b')
    text=raw.decode(); require(text.count('revoke-preservation-47908aa')==2)
    text=text.replace('revoke-preservation-47908aa',NAME)
    require(text.count('P8_REVOKE_PRESERVATION_TRANSFER_PASS files=2')==1)
    text=text.replace('P8_REVOKE_PRESERVATION_TRANSFER_PASS files=2','P8_RELINK_SAVED_TRANSFER_PASS files=2')
    text=text.replace('P8_REVOKE_PRESERVATION_TRANSFER_STOP','P8_RELINK_SAVED_TRANSFER_STOP')
    module=types.ModuleType('saved_binding_transfer'); module.__file__=str(path)
    exec(compile(text,str(path),'exec'),module.__dict__); module.PINS=PINS
    invoke=(REPO/'tools/package8-revoke-completed-invoke.py').read_bytes()
    require(hashlib.sha256(invoke).hexdigest()=='567ce8ff38d6c6d02824062110bbc47aaeb9584acf2a11d50508d83d22835b81')
    invoke=invoke.decode()
    changes={'revoke-readback-3775214':NAME,"ROOT/'reader.py'":"ROOT/'summary.py'",
        "PIN=(13717,'4f0c9e4f27e96f497cb8bfefe5fe3da8bde434d26c91a06776b58dbf9be957e8')":
        "PIN=(6456,'5f4022b7ad0baa34d58bf01af9cac273cd1bbf56841a8f18a4d3b0b170068868')",
        'P8_REVOKE_COMPLETED_APPROVED_EXIT':'P8_RELINK_SAVED_APPROVED_EXIT',
        'P8_REVOKE_COMPLETED_INVOKE_STOP':'P8_RELINK_SAVED_INVOKE_STOP'}
    for old,new in changes.items():
        require(invoke.count(old)==1); invoke=invoke.replace(old,new)
    compile(invoke,'invoke.py','exec')
    module.prepare()
    with (OUT/'invoke.py').open('xb') as f: f.write(invoke.encode())
    print('P8_RELINK_SAVED_PACKAGE_LOCAL_PASS cloud=False credentials=False executed=False')

if __name__=='__main__': prepare()
