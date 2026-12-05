"""Local generator only. No transfer or cloud execution without specific approval."""
import ast
import base64
import gzip
import hashlib
from pathlib import Path
import sys
import types

HERE = Path(__file__).resolve().parent
TEMPLATE_SHA = '2d2a7cd88c5c9557e9b63da65394d4b7190107cc5492f0ea7106e9502e7d6547'
SHA = '3186421650637887bd12838dbff2c366dcc0ab01cf79a86b934f4293f99cc5ed'
SIZE = 12712
EXTRA = """ extra=[('.pal-p8-sdk14-source-upload-a42fda1',{'package8-sdk14-source-upload.py','source.zip','attempt.claim','upload-receipt.json'},'package8-sdk14-source-upload.py',10432,'15060e0a199b2cb077aef73e61d883733f0aaa76a7d3d46a225f8a624e7433ce'),('.pal-p8-sdk14-source-access-0353add',{'package8-sdk14-source-access-review.py','attempt.claim','observations.json'},'package8-sdk14-source-access-review.py',9741,'636a86c2b7838717f7f3e427a9f3a1604f3367fc2b05fec3f25e66457458bdf1'),('.pal-p8-sdk14-builder-base-access-af32143',{'package8-sdk14-builder-base-access.py','attempt.claim','project-before.json','project-proposed.json','project-after.json','repository-before.json','repository-proposed.json','repository-after.json'},'package8-sdk14-builder-base-access.py',12705,'f200c27e4d0de1d0f07b9b4fea6cfd568345af805f2b9aa11dc959d032b040eb')]
 for dirname,names,filename,n,h in extra:
  prior=parent/dirname; directory(prior,0o700); req({p.name for p in prior.iterdir()}==names); verified(prior/filename,n,h)
"""


def prepare(raw):
    if len(raw) != SIZE or hashlib.sha256(raw).hexdigest() != SHA or 13 in raw:
        raise ValueError('SOURCE_PIN')
    ast.parse(raw)
    path = HERE / 'package8-sdk14-source-scope-transfer.py'
    body = path.read_bytes()
    if hashlib.sha256(body).hexdigest() != TEMPLATE_SHA:
        raise ValueError('TEMPLATE_PIN')
    template = types.ModuleType('pinned_transfer'); template.__file__ = str(path)
    exec(compile(body, str(path), 'exec'), template.__dict__)
    program = template.TEMPLATE
    for old, new, count in (
        ('.pal-p8-sdk14-source-scope-7770228', '.pal-p8-sdk14-source-read-88df789', 1),
        ('package8-sdk14-source-scope-review.py', 'package8-sdk14-source-read-grants.py', 1),
        ('size=7493', 'size=' + str(SIZE), 1),
        ('b8ee29f4333e572c10bcb7c74c4809f18cfdb4541087451c368e4fc03a0dfab6', SHA, 1),
        ('P8_SOURCE_SCOPE_TRANSFER_', 'P8_SOURCE_READ_TRANSFER_', 2),
        (' body=gzip.decompress', EXTRA + ' body=gzip.decompress', 1),
    ):
        if program.count(old) != count: raise ValueError('TEMPLATE_SHAPE')
        program = program.replace(old, new)
    encoded = base64.b64encode(gzip.compress(raw, mtime=0)).decode('ascii')
    if program.count('PAYLOAD') != 1: raise ValueError('PAYLOAD_SHAPE')
    program = program.replace('PAYLOAD', repr(encoded))
    ast.parse(program)
    if '\r' in program or gzip.decompress(base64.b64decode(encoded, validate=True)) != raw:
        raise ValueError('TRANSFER_INVALID')
    return "/usr/bin/python3 -B - <<'P8_SOURCE_READ_TRANSFER'\n" + program + 'P8_SOURCE_READ_TRANSFER\n'


if __name__ == '__main__':
    raw = (HERE / 'package8-sdk14-source-read-grants.py').read_bytes()
    result = prepare(raw)
    if sys.argv[1:] == ['--check']:
        assert result == prepare(raw)
        for bad in (b'', raw + b'\r', raw.replace(b'roles/storage.objectViewer', b'roles/storage.objectAdmin'),
                    raw.replace(b'3717da35', b'3717da36')):
            try:
                prepare(bad)
            except ValueError:
                continue
            raise AssertionError('MUTATION_ACCEPTED')
        print('P8_SOURCE_READ_TRANSFER_LOCAL_CHECK_PASS')
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(result.encode('ascii'))
    else:
        raise SystemExit('ARGUMENT')
