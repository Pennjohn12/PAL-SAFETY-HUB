"""Local-only create-new transfer preparation for the one revision GET."""
import base64,hashlib
from pathlib import Path
REPO=Path(__file__).resolve().parents[1]
OUT=REPO/'output/package8-revoke-revision-diagnostic-18732a4'
SHA='d4338f65470926232352cf02d5c9ce7f4740c7f0c5b3f983f50f9bb1193afbce'

def prepare():
    raw=(REPO/'tools/package8-revoke-revision-diagnostic.py').read_bytes()
    if (len(raw),hashlib.sha256(raw).hexdigest())!=(10451,SHA): raise ValueError('REVISION_PIN')
    source='import base64,hashlib,os,stat\nfrom pathlib import Path\n'
    source+="ROOT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902/revoke-revision-diagnostic-18732a4')\n"
    source+='ENCODED='+repr(base64.b64encode(raw).decode('ascii'))+'\nSHA='+repr(SHA)+'\n'
    source+='''def require(ok):
    if not ok: raise ValueError('REVISION_TRANSFER_FAILED')
try:
    os.umask(0o077)
    p=ROOT.parent; s=p.lstat()
    require(p.resolve(strict=True)==p and stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)
    require(not os.path.lexists(ROOT))
    raw=base64.b64decode(ENCODED,validate=True)
    require(len(raw)==10451 and hashlib.sha256(raw).hexdigest()==SHA)
    compile(raw,'diagnostic.py','exec'); ROOT.mkdir(mode=0o700)
    s=ROOT.lstat(); require(ROOT.resolve(strict=True)==ROOT and stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)
    p=ROOT/'diagnostic.py'
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        require(f.write(raw)==len(raw)); f.flush(); os.fsync(f.fileno())
    require(p.resolve(strict=True)==p)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd); require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid() and stat.S_IMODE(a.st_mode)==0o600 and a.st_size==10451)
        with os.fdopen(fd,'rb',closefd=False) as f: actual=f.read(10452)
        b=os.fstat(fd); require(len(actual)==10451 and hashlib.sha256(actual).hexdigest()==SHA and all(getattr(a,k)==getattr(b,k) for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
    finally: os.close(fd)
    require({p.name for p in ROOT.iterdir()}=={'diagnostic.py'})
    print('P8_REVOKE_REVISION_TRANSFER_PASS files=1 credentials=False executed=False')
except Exception:
    print('P8_REVOKE_REVISION_TRANSFER_STOP preserve=True retry=False'); raise SystemExit(1)
'''
    compile(source,'transfer.py','exec'); OUT.mkdir(mode=0o700)
    with (OUT/'transfer.py').open('xb') as f: f.write(source.encode('utf-8'))
    print('LOCAL_REVISION_TRANSFER_PREPARED cloud=False')

if __name__=='__main__': prepare()
