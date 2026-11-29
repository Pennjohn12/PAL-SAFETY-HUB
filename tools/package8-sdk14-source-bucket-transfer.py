"""Local-only generator; reuses the successful transfer template, never executes it."""
import ast
import base64
import gzip
import hashlib
from pathlib import Path
import sys
import types

HERE = Path(__file__).resolve().parent
PINNED_TEMPLATE_SHA = '2d2a7cd88c5c9557e9b63da65394d4b7190107cc5492f0ea7106e9502e7d6547'
READER_SHA = 'd3ef559d9ee948f3dd4a46881aa855237b58f84d200f63cf7f557fe15af6ab61'
READER_SIZE = 4988


def prepare(raw):
    if len(raw) != READER_SIZE or hashlib.sha256(raw).hexdigest() != READER_SHA or 13 in raw:
        raise ValueError('READER_PIN')
    ast.parse(raw)
    path = HERE / 'package8-sdk14-source-scope-transfer.py'
    template_bytes = path.read_bytes()
    if hashlib.sha256(template_bytes).hexdigest() != PINNED_TEMPLATE_SHA:
        raise ValueError('TEMPLATE_PIN')
    module = types.ModuleType('pinned_local_template'); module.__file__ = str(path)
    exec(compile(template_bytes, str(path), 'exec'), module.__dict__)
    program = module.TEMPLATE
    replacements = (
        ('.pal-p8-sdk14-source-scope-7770228', '.pal-p8-sdk14-source-bucket-569dcc2', 1),
        ('package8-sdk14-source-scope-review.py', 'package8-sdk14-source-bucket-review.py', 1),
        ('size=7493', 'size=4988', 1),
        ('b8ee29f4333e572c10bcb7c74c4809f18cfdb4541087451c368e4fc03a0dfab6', READER_SHA, 1),
        ('P8_SOURCE_SCOPE_TRANSFER_', 'P8_SOURCE_BUCKET_TRANSFER_', 2),
    )
    for old, new, count in replacements:
        if program.count(old) != count:
            raise ValueError('TEMPLATE_SHAPE')
        program = program.replace(old, new)
    packed = base64.b64encode(gzip.compress(raw, mtime=0)).decode('ascii')
    if program.count('PAYLOAD') != 1:
        raise ValueError('PAYLOAD_SHAPE')
    program = program.replace('PAYLOAD', repr(packed))
    ast.parse(program)
    if '\r' in program or gzip.decompress(base64.b64decode(packed, validate=True)) != raw:
        raise ValueError('TRANSFER_INVALID')
    return "/usr/bin/python3 -B - <<'P8_BUCKET_TRANSFER'\n" + program + 'P8_BUCKET_TRANSFER\n'


if __name__ == '__main__':
    raw = (HERE / 'package8-sdk14-source-bucket-review.py').read_bytes()
    command = prepare(raw)
    if sys.argv[1:] == ['--check']:
        assert command == prepare(raw)
        for invalid in (b'', raw + b'\r', raw.replace(b'US-CENTRAL1', b'US-EAST1')):
            try:
                prepare(invalid)
            except ValueError:
                continue
            raise AssertionError('MUTATION_ACCEPTED')
        print('P8_BUCKET_TRANSFER_LOCAL_SYNTAX_ROUNDTRIP_MUTATIONS_PASS')
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(command.encode('ascii'))
    else:
        raise SystemExit('ARGUMENT')
