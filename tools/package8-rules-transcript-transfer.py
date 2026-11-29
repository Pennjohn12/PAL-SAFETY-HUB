"""Bounded, user-approved transfer of two pinned policy sources; no cloud API."""
import base64
import hashlib
import os
from pathlib import Path
import stat
import sys
import zlib

ROOT = Path('/home/jvpanettiere/.pal-p8-rules-baseline-1484a5c')
SPECS = (
    ('firestore.rules', 13778, '54565e484da85ec99c0efb4f77183ad0f9e578ab0e39a065083a747d8d0509af'),
    ('storage.rules', 4533, '2fb5033fa5ab6ad8bb95e4c33dba8b6e91fc1f74d74f339831d97cd38b7e2abf'),
)

def records(blobs):
    output = []
    for (name, size, digest), blob in zip(SPECS, blobs, strict=True):
        if len(blob) != size or hashlib.sha256(blob).hexdigest() != digest:
            raise ValueError('provenance')
        encoded = base64.b64encode(zlib.compress(blob, 9)).decode('ascii')
        chunks = [encoded[i:i + 600] for i in range(0, len(encoded), 600)]
        if not 1 <= len(chunks) <= 32:
            raise ValueError('cap')
        for number, chunk in enumerate(chunks):
            output.append(f'P8_RULE_SOURCE|{name}|{number}|{len(chunks)}|{size}|{digest}|{chunk}')
    return output

def read_sources():
    info = ROOT.lstat()
    if (ROOT.resolve() != ROOT or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('root')
    if sorted(p.name for p in ROOT.iterdir()) != ['RESULT', 'STARTED', 'firestore.rules', 'manifest.json', 'storage.rules']:
        raise ValueError('layout')
    blobs = []
    for name, size, _ in SPECS:
        path = ROOT / name
        if path.resolve() != path:
            raise ValueError('path')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size != size):
                raise ValueError('file')
            blobs.append(source.read(size + 1))
    return blobs

def main():
    try:
        if len(sys.argv) != 2 or not sys.argv[1].isascii() or not sys.argv[1].isdecimal():
            raise ValueError('argument')
        index = int(sys.argv[1])
        if not 0 <= index < 64:
            raise ValueError('index')
        output = records(read_sources())
        if index >= len(output):
            raise ValueError('index')
        print(output[index])
        print(f'P8_RULE_SOURCE_RECORD_PASS|{index}|{len(output)}')
        return 0
    except Exception:
        print('P8_RULE_SOURCE_TRANSFER_FAIL')
        return 1

if __name__ == '__main__':
    sys.exit(main())
