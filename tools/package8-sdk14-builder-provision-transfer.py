"""Local-only generator using the passed create-only transfer template."""
import ast
import base64
import gzip
import hashlib
from pathlib import Path
import sys
import types

HERE = Path(__file__).resolve().parent
TEMPLATE_SHA = '2d2a7cd88c5c9557e9b63da65394d4b7190107cc5492f0ea7106e9502e7d6547'
SHA = 'a74ee35c607da1f551584306fbce610c8a312070e00db0d5f23322a1a47a7bcb'
SIZE = 9603


def prepare(raw):
    if len(raw) != SIZE or hashlib.sha256(raw).hexdigest() != SHA or 13 in raw:
        raise ValueError('SOURCE_PIN')
    ast.parse(raw)
    path = HERE / 'package8-sdk14-source-scope-transfer.py'
    body = path.read_bytes()
    if hashlib.sha256(body).hexdigest() != TEMPLATE_SHA:
        raise ValueError('TEMPLATE_PIN')
    module = types.ModuleType('pinned_transfer'); module.__file__ = str(path)
    exec(compile(body, str(path), 'exec'), module.__dict__)
    program = module.TEMPLATE
    for old, new, count in (
        ('.pal-p8-sdk14-source-scope-7770228', '.pal-p8-sdk14-builder-provision-081d624', 1),
        ('package8-sdk14-source-scope-review.py', 'package8-sdk14-builder-provision.py', 1),
        ('size=7493', 'size=' + str(SIZE), 1),
        ('b8ee29f4333e572c10bcb7c74c4809f18cfdb4541087451c368e4fc03a0dfab6', SHA, 1),
        ('P8_SOURCE_SCOPE_TRANSFER_', 'P8_BUILDER_TRANSFER_', 2),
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
    return "/usr/bin/python3 -B - <<'P8_BUILDER_TRANSFER'\n" + program + 'P8_BUILDER_TRANSFER\n'


if __name__ == '__main__':
    raw = (HERE / 'package8-sdk14-builder-provision.py').read_bytes()
    result = prepare(raw)
    if sys.argv[1:] == ['--check']:
        assert result == prepare(raw)
        for bad in (b'', raw + b'\r', raw.replace(b'pal-staging-p8-build', b'pal-staging-p9-build')):
            try:
                prepare(bad)
            except ValueError:
                continue
            raise AssertionError('MUTATION_ACCEPTED')
        print('P8_BUILDER_TRANSFER_LOCAL_CHECK_PASS')
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(result.encode('ascii'))
    else:
        raise SystemExit('ARGUMENT')
