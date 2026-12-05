"""UNRUN: separately approved, one limited provider-metadata readback only."""
import hashlib
import os
from pathlib import Path
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
HERE = ROOT/'provider-effective-313a3db'
PINS = {
    'package8-corrected-readback.py': (6287, '39c25856c7988cc54242ccaef2f582a3327e6e9877578d27ee4864f468e5adfd'),
    'package8-native-provenance-readback.py': (6427, '9a2759db499159bce7941106c0c4ec91514867e65dc551ee34716ffa727d9bcc'),
    'package8-provider-metadata-verifier.py': (22409, '2fbab074c7854e897da6cea6cf1981221e6dc4d99560fa4a21cbe3ed0291c88d'),
    'package8-provider-readback-preparation.py': (3823, '87a298b1ef03d92c8b71e1500906dacf9445405005993551f404555b97f82bb2'),
}


def require(ok):
    if not ok: raise ValueError('PROVIDER_BOOTSTRAP_PIN')


def valid_file(item, uid):
    return (stat.S_ISREG(item.st_mode) and item.st_uid == uid
            and stat.S_IMODE(item.st_mode) == 0o600 and 0 < item.st_size <= 65536)


def directory(path):
    require(path.resolve(strict=True) == path)
    item = path.lstat()
    require(stat.S_ISDIR(item.st_mode) and item.st_uid == os.getuid()
            and stat.S_IMODE(item.st_mode) == 0o700)


def read_private(path):
    require(path.parent == HERE and path.resolve(strict=True) == path)
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before = os.fstat(fd); require(valid_file(before, os.getuid()))
        raw = os.read(fd, 65537); after = os.fstat(fd)
        require(len(raw) == before.st_size and all(getattr(before, key) == getattr(after, key)
            for key in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        return raw
    finally:
        os.close(fd)


def verified_modules():
    require(Path(__file__) == HERE/'package8-provider-readback-run.py')
    directory(ROOT); directory(HERE)
    require({p.name for p in HERE.iterdir()} == set(PINS)|{'package8-provider-readback-run.py'})
    read_private(HERE/'package8-provider-readback-run.py')
    verified = {}
    for name, pin in PINS.items():
        raw = read_private(HERE/name)
        require((len(raw), hashlib.sha256(raw).hexdigest()) == pin)
        verified[name] = raw
    modules = {}
    # Validate all bytes before evaluating any definitions.
    for name, raw in verified.items():
        module = types.ModuleType(name); module.__file__ = str(HERE/name)
        exec(compile(raw, str(HERE/name), 'exec'), module.__dict__)
        modules[name] = module
    return modules['package8-corrected-readback.py'], modules['package8-provider-readback-preparation.py']


def main(argv=None):
    try:
        require((sys.argv[1:] if argv is None else argv) == ['--verify-once'])
        reader, preparation = verified_modules()
        execute, args = preparation.prepare(reader)
    except Exception:
        print('P8_PROVIDER_METADATA_STOP|LOCAL'); return 1
    try:
        return execute(*args)
    except Exception:
        print('P8_PROVIDER_METADATA_STOP|EXECUTION'); return 1


if __name__ == '__main__': sys.exit(main())
