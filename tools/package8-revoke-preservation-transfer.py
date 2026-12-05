"""Local-only transfer preparation. Two files; no cloud execution here."""
import base64
import hashlib
import json
from pathlib import Path
import zlib

REPO=Path(__file__).resolve().parents[1]
OUT=REPO/'output/package8-revoke-preservation-47908aa'
PINS={
    'reader.py':('tools/package8-revoke-preservation-read.py',9942,'90cf024f01596340b5ea7ddfa33c2bafc597c9b43aca957f019bbb5ddd8365c4'),
    'preservation-core.py':('tools/package8-next-preservation-read.py',13750,'1f28774b16aa6515358e5d71239ef44b95475acfada6c5ac636834025ed520cd')}


def prepare():
    files={}
    for name,(relative,size,sha) in PINS.items():
        raw=(REPO/relative).read_bytes()
        if (len(raw),hashlib.sha256(raw).hexdigest())!=(size,sha): raise ValueError('TRANSFER_PIN')
        compile(raw,name,'exec'); files[name]=base64.b64encode(raw).decode('ascii')
    payload=base64.b64encode(zlib.compress(json.dumps(files,sort_keys=True).encode(),9)).decode('ascii')
    source='import base64,hashlib,json,os,stat,zlib\nfrom pathlib import Path\n'
    source+="ROOT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902/revoke-preservation-47908aa')\n"
    source+='PAYLOAD='+repr(payload)+'\nPINS='+repr({n:[v[1],v[2]] for n,v in PINS.items()})+'\n'
    source+='''def require(ok):
    if not ok: raise ValueError('PRESERVATION_TRANSFER_FAILED')
try:
    os.umask(0o077)
    parent=ROOT.parent; s=parent.lstat()
    require(parent.resolve(strict=True)==parent and stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)
    require(not os.path.lexists(ROOT))
    packed=base64.b64decode(PAYLOAD,validate=True); require(len(packed)<=16000)
    dec=zlib.decompressobj(); body=dec.decompress(packed,40001)
    require(len(body)<=40000 and dec.eof and not dec.unused_data and not dec.unconsumed_tail)
    def pairs(items):
        require(len(items)==len(dict(items))); return dict(items)
    values=json.loads(body,object_pairs_hook=pairs); require(type(values) is dict and set(values)==set(PINS))
    files={}
    for name,pin in PINS.items():
        raw=base64.b64decode(values[name],validate=True)
        require((len(raw),hashlib.sha256(raw).hexdigest())==tuple(pin)); compile(raw,name,'exec'); files[name]=raw
    ROOT.mkdir(mode=0o700); s=ROOT.lstat()
    require(ROOT.resolve(strict=True)==ROOT and stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)
    for name,raw in files.items():
        path=ROOT/name
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:
            require(f.write(raw)==len(raw)); f.flush(); os.fsync(f.fileno())
        require(path.resolve(strict=True)==path)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            a=os.fstat(fd); require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid() and stat.S_IMODE(a.st_mode)==0o600 and a.st_size==len(raw))
            with os.fdopen(fd,'rb',closefd=False) as f: actual=f.read(len(raw)+1)
            b=os.fstat(fd); require(actual==raw and all(getattr(a,k)==getattr(b,k) for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        finally: os.close(fd)
    require({p.name for p in ROOT.iterdir()}==set(PINS))
    print('P8_REVOKE_PRESERVATION_TRANSFER_PASS files=2 credentials=False executed=False')
except Exception:
    print('P8_REVOKE_PRESERVATION_TRANSFER_STOP preserve=True retry=False'); raise SystemExit(1)
'''
    compile(source,'transfer.py','exec'); OUT.mkdir(mode=0o700)
    with (OUT/'transfer.py').open('xb') as f: f.write(source.encode())
    print('LOCAL_REVOKE_PRESERVATION_TRANSFER_PREPARED cloud=False')


if __name__=='__main__': prepare()
