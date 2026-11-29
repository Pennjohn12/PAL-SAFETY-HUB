"""Local-only generated two-file transfer. Print, never execute cloud commands."""
import ast
import base64
import gzip
import hashlib
from pathlib import Path
import sys
import types

HERE = Path(__file__).resolve().parent
SHA = '15060e0a199b2cb077aef73e61d883733f0aaa76a7d3d46a225f8a624e7433ce'
SIZE = 10432
ZIP_SHA = '57492250653291819b2c02d778defb5f25797c8299106e7deae85845f7e8a30c'
ZIP_SIZE = 153824
TEMPLATE_SHA = '2d2a7cd88c5c9557e9b63da65394d4b7190107cc5492f0ea7106e9502e7d6547'
OLD_WRITE = ''' root.mkdir(mode=0o700); directory(root,0o700)
 fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as f: req(f.write(body)==size); f.flush(); os.fsync(f.fileno())
 req({p.name for p in root.iterdir()}=={name}); verified(root/name,size,sha)
'''
NEW_WRITE = ''' zip_body=gzip.decompress(base64.b64decode(ZIP_PAYLOAD,validate=True))
 zip_size=153824; zip_sha='57492250653291819b2c02d778defb5f25797c8299106e7deae85845f7e8a30c'
 req(len(zip_body)==zip_size and hashlib.sha256(zip_body).hexdigest()==zip_sha)
 root.mkdir(mode=0o700); directory(root,0o700)
 for filename,data,n,h in ((name,body,size,sha),('source.zip',zip_body,zip_size,zip_sha)):
  fd=os.open(root/filename,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
  with os.fdopen(fd,'wb') as f: req(f.write(data)==n); f.flush(); os.fsync(f.fileno())
  verified(root/filename,n,h)
 req({p.name for p in root.iterdir()}=={name,'source.zip'})
'''


def require(ok):
    if not ok: raise ValueError('TRANSFER_INVALID')


def prepare(raw, payload):
    require(len(raw) == SIZE and hashlib.sha256(raw).hexdigest() == SHA and 13 not in raw)
    require(len(payload) == ZIP_SIZE and hashlib.sha256(payload).hexdigest() == ZIP_SHA)
    ast.parse(raw)
    path = HERE / 'package8-sdk14-source-scope-transfer.py'
    source = path.read_bytes()
    require(hashlib.sha256(source).hexdigest() == TEMPLATE_SHA)
    template = types.ModuleType('pinned_transfer'); template.__file__ = str(path)
    exec(compile(source, str(path), 'exec'), template.__dict__)
    program = template.TEMPLATE
    for old, new, count in (
        ('.pal-p8-sdk14-source-scope-7770228', '.pal-p8-sdk14-source-upload-a42fda1', 1),
        ('package8-sdk14-source-scope-review.py', 'package8-sdk14-source-upload.py', 1),
        ('size=7493', 'size=' + str(SIZE), 1),
        ('b8ee29f4333e572c10bcb7c74c4809f18cfdb4541087451c368e4fc03a0dfab6', SHA, 1),
        ('P8_SOURCE_SCOPE_TRANSFER_', 'P8_SOURCE_UPLOAD_TRANSFER_', 2),
        (OLD_WRITE, NEW_WRITE, 1),
    ):
        require(program.count(old) == count)
        program = program.replace(old, new)
    for placeholder, body in [('ZIP_PAYLOAD', payload), ('PAYLOAD', raw)]:
        encoded = base64.b64encode(gzip.compress(body, mtime=0)).decode('ascii')
        require(program.count(placeholder) == 1)
        program = program.replace(placeholder, repr(encoded))
        require(gzip.decompress(base64.b64decode(encoded, validate=True)) == body)
    ast.parse(program); require('\r' not in program)
    return "/usr/bin/python3 -B - <<'P8_SOURCE_UPLOAD_TRANSFER'\n" + program + 'P8_SOURCE_UPLOAD_TRANSFER\n'


if __name__ == '__main__':
    raw = (HERE / 'package8-sdk14-source-upload.py').read_bytes()
    payload = (HERE.parent / 'output/package8-sdk14-upload-a42fda1/source.zip').read_bytes()
    result = prepare(raw, payload)
    if sys.argv[1:] == ['--check']:
        require(result == prepare(raw, payload))
        for runner, archive in [(raw + b'\r', payload), (raw, payload + b'x'), (b'', payload), (raw, b'')]:
            try: prepare(runner, archive)
            except ValueError: continue
            raise AssertionError('MUTATION_ACCEPTED')
        print('P8_SOURCE_UPLOAD_TRANSFER_LOCAL_PASS')
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(result.encode('ascii'))
    else:
        raise SystemExit('ARGUMENT')
