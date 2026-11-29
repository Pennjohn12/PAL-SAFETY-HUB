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
UPLOAD = HOME / 'p8-inventory-v10-5521415.tgz'
ARCHIVE_SIZE = 15501
ARCHIVE_SHA = '5f3425226d3909465d97e9767a52e0fee8f9f049c4d2bb69f7af5516defb251b'
FILES = {
 'pal-p8-inventory-diagnostic-protocol-v10.sh': (5460, 'c44c5a7dd212357c8daa39e10dc9789444c19b74ae79098c51dcfcf4b9bd799e'),
 'pal-p8-inventory-durable-v10-diagnostic-readback.sh': (2615, '27473a88498541a9f5ce6eaf10786544e4c183ff0b36e3e7e8394fd643398bc7'),
 'pal-p8-inventory-durable-v10-readback.sh': (1918, '5c8707c933c2c217df74f3761b4c25e9a9fbcf82dfb47dee2f44e167137f581b'),
 'pal-p8-inventory-durable-v10-wrapper.sh': (11557, '6dde0f16f1809bb422886ae890f4c5a94158457cf80aeeded91bac59ae60dc1c'),
 'pal-p8-inventory-output-parser-v10.sh': (3703, '906045870942766ddd89c365c48aecea740279baab19f82e1893c9218fc50132'),
 'pal-p8-staging-readonly-inventory-v10.sh': (65526, 'c7ef787ea613f6f7a428ffa8c8cbca889d27dea43abe59677991a528bbcdd173')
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
        print('P8_V10_SIX_SCRIPTS_INSTALLED_PASS')
        return 0
    except Exception:
        print('P8_V10_INSTALL_STOP|' + stage)
        return 1

if __name__ == '__main__':
    sys.exit(main())
