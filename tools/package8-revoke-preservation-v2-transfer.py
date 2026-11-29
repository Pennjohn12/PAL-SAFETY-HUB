"""Prepare the corrected two-file transfer locally; no credential/API use."""
import hashlib
from pathlib import Path
import types

REPO=Path(__file__).resolve().parents[1]


def prepare():
    path=REPO/'tools/package8-revoke-preservation-transfer.py'; raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!='2db7ec38a8ce69bdf133cac8da2a0c591fa9908748277eef037beea86336ad2b':
        raise ValueError('TRANSFER_HELPER_PIN')
    old='revoke-preservation-47908aa'; new='revoke-preservation-v2-013bb0c'
    text=raw.decode();
    if text.count(old)!=2: raise ValueError('TRANSFER_PATH_COUNT')
    m=types.ModuleType('corrected_transfer'); m.__file__=str(path)
    exec(compile(text.replace(old,new),str(path),'exec'),m.__dict__)
    m.PINS={**m.PINS,'reader.py':('tools/package8-revoke-preservation-v2.py',2927,
        '3696bc1d34848de8169d5fe634716de1bba0eedc4743d21af32e1122bceebcda')}
    m.prepare()


if __name__=='__main__': prepare()
