"""Prepare a hash-gated in-memory reader capsule locally; never execute it."""
import ast
import base64
import gzip
import hashlib
from pathlib import Path
import sys

PATH = Path(__file__).with_name('package8-script-policy-target-read.py')
SIZE = 9948
SHA = '2351a8a74eb5cde3d9650b3815e199e03ae1f9875e1cf2910d2036678814b76a'


def prepare(raw):
    if len(raw) != SIZE or hashlib.sha256(raw).hexdigest() != SHA or 13 in raw:
        raise ValueError('PIN')
    ast.parse(raw)
    encoded = base64.b64encode(gzip.compress(raw, mtime=0)).decode('ascii')
    body = f"""import base64,gzip,hashlib,sys
try:
 raw=gzip.decompress(base64.b64decode({encoded!r},validate=True))
 if len(raw)!={SIZE} or hashlib.sha256(raw).hexdigest()!={SHA!r} or 13 in raw: raise ValueError('PIN')
 scope={{'__name__':'verified_target_reader'}}
 exec(compile(raw,'verified_target_reader','exec'),scope)
except Exception:
 print('P8_TARGET_TRANSFER_PIN_STOP'); sys.exit(1)
sys.argv=['verified_target_reader','--read-once']
code=scope['main']()
print('P8_TARGET_READ_EXIT='+str(code))
sys.exit(code)
"""
    ast.parse(body)
    if gzip.decompress(base64.b64decode(encoded, validate=True)) != raw:
        raise ValueError('ROUNDTRIP')
    return "/usr/bin/python3 -B - <<'P8_TARGET_READ_ONCE'\n" + body + 'P8_TARGET_READ_ONCE\n'


if __name__ == '__main__':
    raw = PATH.read_bytes()
    command = prepare(raw)
    if sys.argv[1:] == ['--check']:
        assert command == prepare(raw)
        for bad in (b'', raw + b'\r', raw.replace(b'cloudfunctions.googleapis.com', b'wrong.example.invalid')):
            try:
                prepare(bad)
            except ValueError:
                continue
            raise AssertionError('MUTATION_ACCEPTED')
        print('P8_TARGET_TRANSFER_LOCAL_PASS')
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(command.encode('ascii'))
    else:
        raise SystemExit('ARGUMENT')
