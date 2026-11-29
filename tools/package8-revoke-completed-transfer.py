"""Prepare three hash-pinned read-only files; no credentials/network/execution."""
import hashlib
from pathlib import Path
import types

REPO=Path(__file__).resolve().parents[1]
PINS={
    'reader.py':('tools/package8-revoke-completed-read.py',13717,'4f0c9e4f27e96f497cb8bfefe5fe3da8bde434d26c91a06776b58dbf9be957e8'),
    'existing-service.py':('tools/package8-revoke-existing-service-postcheck.py',3499,'2358f206fe77fb063b73fdaedac9f329f02c52eacd524415f59901a81404ea5e'),
    'preservation-core.py':('tools/package8-next-preservation-read.py',13750,'1f28774b16aa6515358e5d71239ef44b95475acfada6c5ac636834025ed520cd')}

def prepare():
    path=REPO/'tools/package8-revoke-preservation-transfer.py'; raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!='2db7ec38a8ce69bdf133cac8da2a0c591fa9908748277eef037beea86336ad2b':
        raise ValueError('TRANSFER_HELPER_PIN')
    text=raw.decode()
    replacements={'revoke-preservation-47908aa':'revoke-readback-3775214',
        'len(packed)<=16000':'len(packed)<=24000','packed,40001':'packed,60001',
        'len(body)<=40000':'len(body)<=60000',
        'P8_REVOKE_PRESERVATION_TRANSFER_PASS files=2':'P8_REVOKE_COMPLETED_TRANSFER_PASS files=3',
        'P8_REVOKE_PRESERVATION_TRANSFER_STOP':'P8_REVOKE_COMPLETED_TRANSFER_STOP'}
    for old,new in replacements.items():
        if text.count(old)!=(2 if old=='revoke-preservation-47908aa' else 1): raise ValueError('TRANSFER_SOURCE_SHAPE')
        text=text.replace(old,new)
    module=types.ModuleType('completed_transfer'); module.__file__=str(path)
    exec(compile(text,str(path),'exec'),module.__dict__)
    module.PINS=PINS; module.prepare()

if __name__=='__main__': prepare()
