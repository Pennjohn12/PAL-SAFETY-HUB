"""Local generator only; prints a reviewed transfer, never runs it."""
import ast
import base64
import gzip
import hashlib
from pathlib import Path
import sys
import types

HERE = Path(__file__).resolve().parent
TEMPLATE_SHA = '2d2a7cd88c5c9557e9b63da65394d4b7190107cc5492f0ea7106e9502e7d6547'
SHA = '636a86c2b7838717f7f3e427a9f3a1604f3367fc2b05fec3f25e66457458bdf1'
SIZE = 9741
EXTRA = """ prior=parent/'.pal-p8-sdk14-source-upload-a42fda1'; directory(prior,0o700)
 req({p.name for p in prior.iterdir()}=={'package8-sdk14-source-upload.py','source.zip','attempt.claim','upload-receipt.json'})
 verified(prior/'package8-sdk14-source-upload.py',10432,'15060e0a199b2cb077aef73e61d883733f0aaa76a7d3d46a225f8a624e7433ce')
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
        ('.pal-p8-sdk14-source-scope-7770228', '.pal-p8-sdk14-source-access-0353add', 1),
        ('package8-sdk14-source-scope-review.py', 'package8-sdk14-source-access-review.py', 1),
        ('size=7493', 'size=' + str(SIZE), 1),
        ('b8ee29f4333e572c10bcb7c74c4809f18cfdb4541087451c368e4fc03a0dfab6', SHA, 1),
        ('P8_SOURCE_SCOPE_TRANSFER_', 'P8_SOURCE_ACCESS_TRANSFER_', 2),
        (' body=gzip.decompress', EXTRA + ' body=gzip.decompress', 1),
    ):
        if program.count(old) != count:
            raise ValueError('TEMPLATE_SHAPE')
        program = program.replace(old, new)
    encoded = base64.b64encode(gzip.compress(raw, mtime=0)).decode('ascii')
    if program.count('PAYLOAD') != 1:
        raise ValueError('PAYLOAD_SHAPE')
    program = program.replace('PAYLOAD', repr(encoded))
    ast.parse(program)
    if '\r' in program or gzip.decompress(base64.b64decode(encoded, validate=True)) != raw:
        raise ValueError('TRANSFER_INVALID')
    return "/usr/bin/python3 -B - <<'P8_ACCESS_TRANSFER'\n" + program + 'P8_ACCESS_TRANSFER\n'


if __name__ == '__main__':
    raw = (HERE / 'package8-sdk14-source-access-review.py').read_bytes()
    result = prepare(raw)
    if sys.argv[1:] == ['--check']:
        assert result == prepare(raw)
        for bad in (b'', raw + b'\r', raw.replace(b'1792376087399635', b'1792376087399636'),
                    raw.replace(b':testIamPermissions', b':setIamPolicy')):
            try:
                prepare(bad)
            except ValueError:
                continue
            raise AssertionError('MUTATION_ACCEPTED')
        print('P8_SOURCE_ACCESS_TRANSFER_LOCAL_CHECK_PASS')
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(result.encode('ascii'))
    else:
        raise SystemExit('ARGUMENT')
