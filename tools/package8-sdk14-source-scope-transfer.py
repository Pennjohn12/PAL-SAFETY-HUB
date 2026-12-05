"""Local transfer preparation only; prints a command, never executes it.

The unchanged fd033e7 reader still requires renewed transfer/run approval.
"""
import ast
import base64
import gzip
import hashlib
from pathlib import Path
import sys

SOURCE = Path(__file__).resolve().parent / 'package8-sdk14-source-scope-review.py'
SHA = 'b8ee29f4333e572c10bcb7c74c4809f18cfdb4541087451c368e4fc03a0dfab6'
TEMPLATE = '''import os,sys,stat,hashlib,gzip,base64
from pathlib import Path
def req(ok):
 if not ok: raise ValueError('STOP')
def directory(p,mode=None):
 s=p.lstat(); req(p.resolve(strict=True)==p and stat.S_ISDIR(s.st_mode) and not p.is_symlink() and s.st_uid==os.getuid()); req(mode is None or stat.S_IMODE(s.st_mode)==mode)
def verified(p,n,h):
 req(p.resolve(strict=True)==p)
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  s=os.fstat(fd); req(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_size==n)
  b=os.read(fd,n+1); t=os.fstat(fd); req(all(getattr(s,k)==getattr(t,k) for k in ('st_dev','st_ino','st_mode','st_uid','st_size','st_mtime_ns','st_ctime_ns'))); req(len(b)==n and hashlib.sha256(b).hexdigest()==h)
 finally: os.close(fd)
try:
 os.umask(0o077)
 parent=Path('/home/jvpanettiere'); directory(parent)
 root=parent/'.pal-p8-sdk14-source-scope-7770228'; req(not os.path.lexists(root))
 groups=[('.pal-p8-sdk14-global-role-review-9245a68',{'package8-sdk14-agent-role-review.py':(5814,'24bf5ff5942d402eb5156ca9eb20d6cb40480f10bd53363e46553208e38631df')}),('.pal-p8-sdk14-access-gap-40291c9',{'package8-sdk14-access-gap.py':(8804,'a439e9836e813728504039425aaa2567127e03dd1a7ff3d79052f65c463ca7ea')}),('.pal-p8-sdk14-restricted-preflight-66ffca2',{'package8-sdk14-final-preflight.py':(14683,'32e7dc7e50e7bad57bf9928bd897295dc930ad00dadddea4929f8301daf7283a'),'package8-sdk14-build-context.py':(12899,'2570397bf4dfd37d7becb2e7a5401e26fae6c28df5a764dbe5aca9d3ad648216'),'package8-disabled-readback-diagnostic.py':(13766,'800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9')})]
 for dirname,pins in groups:
  prior=parent/dirname; directory(prior,0o700); req({p.name for p in prior.iterdir()}==set(pins))
  for name,(n,h) in pins.items(): verified(prior/name,n,h)
 for tool in ('/usr/bin/python3','/usr/bin/timeout','/usr/lib/google-cloud-sdk/bin/gcloud'): req(os.path.isfile(tool) and os.access(tool,os.X_OK))
 body=gzip.decompress(base64.b64decode(PAYLOAD,validate=True)); name='package8-sdk14-source-scope-review.py'; size=7493; sha='b8ee29f4333e572c10bcb7c74c4809f18cfdb4541087451c368e4fc03a0dfab6'
 req(len(body)==size and hashlib.sha256(body).hexdigest()==sha and 13 not in body); compile(body,name,'exec')
 root.mkdir(mode=0o700); directory(root,0o700)
 fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as f: req(f.write(body)==size); f.flush(); os.fsync(f.fileno())
 req({p.name for p in root.iterdir()}=={name}); verified(root/name,size,sha)
 print('P8_SOURCE_SCOPE_TRANSFER_PASS')
except Exception:
 print('P8_SOURCE_SCOPE_TRANSFER_STOP'); sys.exit(1)
'''


def prepare(raw):
    if len(raw) != 7493 or hashlib.sha256(raw).hexdigest() != SHA or 13 in raw:
        raise ValueError('SOURCE_PIN')
    ast.parse(raw)
    encoded = base64.b64encode(gzip.compress(raw, mtime=0)).decode('ascii')
    program = TEMPLATE.replace('PAYLOAD', repr(encoded))
    ast.parse(program)
    if '\r' in program or gzip.decompress(base64.b64decode(encoded, validate=True)) != raw:
        raise ValueError('TRANSFER_INVALID')
    return "/usr/bin/python3 -B - <<'P8_SOURCE_TRANSFER'\n" + program + 'P8_SOURCE_TRANSFER\n'


if __name__ == '__main__':
    command = prepare(SOURCE.read_bytes())
    if sys.argv[1:] == ['--check']:
        assert command == prepare(SOURCE.read_bytes())
        for invalid in (b'', SOURCE.read_bytes() + b'\r', SOURCE.read_bytes().replace(b'FAILED', b'ACTIVE')):
            try:
                prepare(invalid)
            except ValueError:
                continue
            raise AssertionError('MUTATION_ACCEPTED')
        print('P8_TRANSFER_LOCAL_SYNTAX_ROUNDTRIP_MUTATIONS_PASS')
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(command.encode('ascii'))
    else:
        raise SystemExit('ARGUMENT')
