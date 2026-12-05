"""Local deterministic transfer preparation. Does not execute its output.

Transfers reviewed definitions only; copies the already-preserved source ZIP
inside Cloud Shell after its exact byte/type/owner checks. No cloud source GET.
"""
import ast
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / 'output/package8-first-disabled-update-46bea39-r02'
RUNNER = 'tools/package8-sdk14-first-update-run.py'
RUNNER_PIN = (16848, 'bfc74a67839f00d3cd0e4b713b1921ae4aec6025d6559e246ad838ea89fb1334')
REMOTE = '/home/jvpanettiere/.pal-p8-sdk14-first-update-46bea39'
EXISTING_ZIP = '/home/jvpanettiere/.pal-p8-sdk14-source-upload-a42fda1/source.zip'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def require(ok):
    if not ok: raise ValueError('PACKAGE_INVALID')


def pins():
    raw = (REPO / RUNNER).read_bytes()
    require((len(raw), hashlib.sha256(raw).hexdigest()) == RUNNER_PIN)
    tree = ast.parse(raw)
    assignment = next(n for n in tree.body if isinstance(n, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == 'PINS' for t in n.targets))
    result = ast.literal_eval(assignment.value)
    return {**result, RUNNER: RUNNER_PIN}


def make_payload():
    expected = pins()
    result = {}
    for name, pin in expected.items():
        if name == 'source.zip': continue
        require(name.startswith(('tools/', 'output/')) and all(x not in ('', '.', '..') for x in name.split('/')))
        raw = (REPO / name).read_bytes()
        require((len(raw), hashlib.sha256(raw).hexdigest()) == pin)
        result[name] = base64.b64encode(raw).decode('ascii')
    return expected, gzip.compress(canonical(result), compresslevel=9, mtime=0)


def decode_payload(payload, expected):
    """Same closed-set size/hash checks used by the generated bootstrap."""
    def pairs(items):
        require(len(items) == len(dict(items))); return dict(items)
    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
        raw = stream.read(524289)
    require(len(raw) <= 524288)
    record = json.loads(raw, object_pairs_hook=pairs)
    require(type(record) is dict and set(record) == set(expected) - {'source.zip'})
    result = {}
    for name, encoded in record.items():
        require(type(encoded) is str)
        content = base64.b64decode(encoded, validate=True)
        require(base64.b64encode(content).decode('ascii') == encoded)
        require((len(content), hashlib.sha256(content).hexdigest()) == expected[name])
        result[name] = content
    return result


def bootstrap(payload, expected):
    encoded = base64.b64encode(payload).decode('ascii')
    # Payload is base64 data, never interpolated untrusted shell/source text.
    # Helpers are parsed from this file without execution to keep decoder parity.
    tree = ast.parse(Path(__file__).read_text())
    selected = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in {'require', 'decode_payload'}]
    helpers = '\n\n'.join(ast.unparse(n) for n in selected)
    source = '''import base64, gzip, hashlib, io, json, os, stat
from pathlib import Path
'''
    source += f'ROOT = Path({REMOTE!r})\nOLD_ZIP = Path({EXISTING_ZIP!r})\nEXPECTED = {expected!r}\n'
    source += 'ENCODED = (\n' + '\n'.join(repr(encoded[i:i + 768]) for i in range(0, len(encoded), 768)) + '\n)\n'
    source += f'COMPRESSED_SHA = {hashlib.sha256(payload).hexdigest()!r}\n'
    source += helpers + '''

def directory(path, private=True):
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid())
    if private: require(stat.S_IMODE(info.st_mode) == 0o700)

def checked(path, pin):
    require(path.resolve(strict=True) == path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        a = os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_uid == os.getuid() and stat.S_IMODE(a.st_mode) == 0o600 and a.st_size == pin[0])
        with os.fdopen(fd, 'rb', closefd=False) as stream: raw = stream.read(pin[0] + 1)
        b = os.fstat(fd)
        require(all(getattr(a, k) == getattr(b, k) for k in ('st_dev', 'st_ino', 'st_uid', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns')))
        require((len(raw), hashlib.sha256(raw).hexdigest()) == pin)
        return raw
    finally: os.close(fd)

try:
    os.umask(0o077)
    directory(ROOT.parent, False)
    require(not os.path.lexists(ROOT))
    compressed = base64.b64decode(ENCODED, validate=True)
    require(hashlib.sha256(compressed).hexdigest() == COMPRESSED_SHA)
    contents = decode_payload(compressed, EXPECTED)
    directory(OLD_ZIP.parent)
    contents['source.zip'] = checked(OLD_ZIP, EXPECTED['source.zip'])
    for name, raw in contents.items():
        if name.endswith('.py'): compile(raw, name, 'exec')
    ROOT.mkdir(mode=0o700)
    directory(ROOT)
    dirs = ('tools', 'output', 'output/package8-sdk14-disabled-4cc931d')
    for name in dirs:
        (ROOT / name).mkdir(mode=0o700)
        directory(ROOT / name)
    for name in sorted(contents):
        fd = os.open(ROOT / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            require(stream.write(contents[name]) == len(contents[name])); stream.flush(); os.fsync(stream.fileno())
        checked(ROOT / name, EXPECTED[name])
    actual = set()
    for parent, children, files in os.walk(ROOT, followlinks=False):
        for child in children:
            path = Path(parent) / child
            require(path.relative_to(ROOT).as_posix() in dirs); directory(path)
        actual.update((Path(parent) / name).relative_to(ROOT).as_posix() for name in files)
    require(actual == set(EXPECTED))
    print('P8_FIRST_UPDATE_TRANSFER_PASS files=16 source_copy_verified=True executed=False')
except Exception:
    print('P8_FIRST_UPDATE_TRANSFER_STOP preserve=True retry=False')
    raise SystemExit(1)
'''
    require(len(expected) == 16)
    compile(source, 'transfer-bootstrap', 'exec')
    return source


def main():
    require(sys.argv[1:] == ['--prepare-local-only'])
    expected, payload = make_payload()
    decoded = decode_payload(payload, expected)
    require(len(decoded) == 15)
    script = bootstrap(payload, expected).encode('ascii')
    # No replacement/deletion: every locally generated candidate is preserved.
    OUT.mkdir()
    files = {'transfer.py': script, 'capsule.json.gz': payload,
             'manifest.json': canonical({'remoteRoot': REMOTE, 'existingZip': EXISTING_ZIP,
                'files': {k: {'bytes': v[0], 'sha256': v[1]} for k, v in sorted(expected.items())},
                'transferSha256': hashlib.sha256(script).hexdigest(),
                'compressedSha256': hashlib.sha256(payload).hexdigest(),
                'executed': False, 'deploymentAuthorized': False}) + b'\n'}
    for name, raw in files.items():
        with (OUT / name).open('xb') as stream: require(stream.write(raw) == len(raw))
    print('LOCAL_PACKAGE_PASS files=16 transferred=15 reused_zip=1 executed=False')


if __name__ == '__main__': main()
