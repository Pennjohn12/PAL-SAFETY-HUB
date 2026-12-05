"""Install six exact reviewed scripts from one local upload; do not invoke them."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import zlib

HOME = Path('/home/jvpanettiere')
UPLOAD = HOME / 'p8-inventory-v9-0e45fb4.tgz'
ARCHIVE_SIZE = 15490
ARCHIVE_SHA = '9879ccd36b83df6f66db75b043e269e229e802333c31740d9d8b0096fd1bae8e'
FILES = {
 'pal-p8-inventory-diagnostic-protocol-v9.sh': (5386, '2bca72b72e1fcc002f332a9d1d94ab26ebeb4d5ecd6133ed6cb44ff134cd9a58'),
 'pal-p8-inventory-durable-v9-diagnostic-readback.sh': (2586, '443a5d1165d7ee4a943ff3ab750c19ea688e307656e754d9faa36fe1d0b62697'),
 'pal-p8-inventory-durable-v9-readback.sh': (1913, '3661fa2aaa08a357aa691bd625347a2a5279f0390d03a88b9548959fe20ff53b'),
 'pal-p8-inventory-durable-v9-wrapper.sh': (11503, '28e0d5927d2ce95e4024952d82787581151e6bc3e585ccfa8f84f3c979ee3708'),
 'pal-p8-inventory-output-parser-v9.sh': (3703, '906045870942766ddd89c365c48aecea740279baab19f82e1893c9218fc50132'),
 'pal-p8-staging-readonly-inventory-v9.sh': (65510, 'c852e29d8a727ffa40640288edfe0cf20c38372854e8c5c55e4efb19c38628d2')
}

def unpack(raw):
    if len(raw) != ARCHIVE_SIZE or hashlib.sha256(raw).hexdigest() != ARCHIVE_SHA:
        raise ValueError('archive')
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    decoded = decoder.decompress(raw, 131073)
    if len(decoded) > 131072 or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise ValueError('compression')
    values = {}
    with tarfile.open(fileobj=io.BytesIO(decoded), mode='r:') as archive:
        members = archive.getmembers()
        if len(members) != len(FILES) or {m.name for m in members} != set(FILES):
            raise ValueError('members')
        for member in members:
            size, digest = FILES[member.name]
            if not member.isfile() or member.size != size or member.mode != 0o600:
                raise ValueError('member type')
            body = archive.extractfile(member).read(size + 1)
            if len(body) != size or hashlib.sha256(body).hexdigest() != digest or b'\r' in body:
                raise ValueError('source')
            values[member.name] = body
    return values

def main():
    stage = 'PATH'
    try:
        if HOME.resolve(strict=True) != HOME or HOME.stat().st_uid != os.getuid():
            raise ValueError('home')
        info = UPLOAD.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) not in (0o600, 0o644) or info.st_size != ARCHIVE_SIZE:
            raise ValueError('upload')
        stage = 'ARCHIVE'
        values = unpack(UPLOAD.read_bytes())
        stage = 'ABSENCE_SYNTAX'
        for name, body in values.items():
            if os.path.lexists(HOME / name):
                raise ValueError('collision')
            subprocess.run(['/usr/bin/bash', '-n'], input=body, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=15, check=True)
        stage = 'INSTALL'
        for name, body in values.items():
            fd = os.open(HOME / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(body)
                stream.flush()
                os.fsync(stream.fileno())
            saved = (HOME / name).lstat()
            if not stat.S_ISREG(saved.st_mode) or saved.st_uid != os.getuid() or stat.S_IMODE(saved.st_mode) != 0o600 or (HOME / name).read_bytes() != body:
                raise ValueError('readback')
        print('P8_V9_SIX_SCRIPTS_INSTALLED_PASS')
        return 0
    except Exception:
        print('P8_V9_INSTALL_STOP|' + stage)
        return 1

if __name__ == '__main__':
    sys.exit(main())
