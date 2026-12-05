"""Approved one-shot reader entry; stable exact bytes before any execution."""
import hashlib
import os
from pathlib import Path
import stat
import sys

ROOT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902/revoke-readback-3775214')
PIN=(13717,'4f0c9e4f27e96f497cb8bfefe5fe3da8bde434d26c91a06776b58dbf9be957e8')

def require(ok):
    if not ok: raise ValueError('COMPLETED_INVOKE_FAILED')

def main():
    try:
        os.umask(0o077)
        for p in (ROOT.parent,ROOT):
            s=p.lstat(); require(p.resolve(strict=True)==p and stat.S_ISDIR(s.st_mode)
                and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)
        path=ROOT/'reader.py'; require(path.resolve(strict=True)==path)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            a=os.fstat(fd); require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid()
                and stat.S_IMODE(a.st_mode)==0o600 and a.st_size==PIN[0])
            with os.fdopen(fd,'rb',closefd=False) as f: raw=f.read(PIN[0]+1)
            b=os.fstat(fd)
            require((len(raw),hashlib.sha256(raw).hexdigest())==PIN and all(getattr(a,k)==getattr(b,k)
                for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        finally: os.close(fd)
        ns={'__name__':'approved_completed_reader','__file__':str(path)}
        exec(compile(raw,str(path),'exec'),ns)
        sys.argv=[str(path),'--sha256',PIN[1]]
        code=ns['main'](); require(type(code) is int and code in (0,1))
        print('P8_REVOKE_COMPLETED_APPROVED_EXIT='+str(code)); return code
    except Exception:
        print('P8_REVOKE_COMPLETED_INVOKE_STOP retry=False preserve=True'); return 1

if __name__=='__main__': raise SystemExit(main())
