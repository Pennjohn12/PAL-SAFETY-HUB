"""Local deterministic ZIP from the frozen audited tar, never current source.

No extraction, dependency execution, network or overwrite. The ZIP is the
Functions API payload; the original tar and deployment config stay preserved.
"""
import hashlib
import io
import json
from pathlib import Path
import stat
import sys
import tarfile
import types
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FROZEN = ROOT / 'output/package8-sdk14-disabled-4cc931d'
DEST = ROOT / 'output/package8-sdk14-upload-a42fda1'
CHECK_SHA = 'c4ccb2e31b1461a9c2f54c9a5c789c9489db58e3a6c51d50916d11219979d450'


def require(ok):
    if not ok:
        raise ValueError('UPLOAD_PREPARATION_INVALID')


def checker():
    path = ROOT / 'tools/package8-sdk14-upload-check.py'
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == CHECK_SHA)
    module = types.ModuleType('pinned_upload_checker'); module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def prepare(raw, manifest_raw):
    check = checker()
    require(len(raw) == 46578 and hashlib.sha256(raw).hexdigest() == check.SOURCE_SHA)
    require(hashlib.sha256(manifest_raw).hexdigest() == check.MANIFEST_SHA)
    manifest = json.loads(manifest_raw)
    expected = {f['path']: f for f in manifest['files']}
    bodies = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
        entries = archive.getmembers()
        require(len(entries) == 18 and len({e.name for e in entries}) == 18
                and {e.name for e in entries} == set(expected))
        for entry in entries:
            meta = expected[entry.name]
            require(entry.isfile() and not entry.pax_headers and entry.size == meta['bytes'])
            body = archive.extractfile(entry).read(entry.size + 1)
            require(len(body) == entry.size and hashlib.sha256(body).hexdigest() == meta['sha256'])
            if entry.name.startswith(check.PREFIX):
                bodies[entry.name[len(check.PREFIX):]] = body
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        for name, body in sorted(bodies.items()):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o600) << 16
            entry.compress_type = zipfile.ZIP_STORED
            archive.writestr(entry, body)
    payload = out.getvalue()
    verified = check.verify_upload(payload)
    receipt = {**verified, 'zipBytes': len(payload), 'sourceManifestSha256': check.MANIFEST_SHA,
               'checkerSha256': CHECK_SHA, 'uploaded': False,
               'members': [{'path': n, 'bytes': len(b), 'sha256': hashlib.sha256(b).hexdigest()}
                           for n, b in sorted(bodies.items())],
               'limits': 'Local payload only; no upload, generation, managed-copy, IAM or build attestation.'}
    return payload, receipt


def main():
    require(sys.argv[1:] in (['--check'], ['--create-local']))
    for path in (FROZEN / 'source.tgz', FROZEN / 'manifest.json'):
        require(path.is_file() and not path.is_symlink() and path.resolve() == path)
    raw = (FROZEN / 'source.tgz').read_bytes()
    manifest = (FROZEN / 'manifest.json').read_bytes()
    payload, receipt = prepare(raw, manifest)
    require(prepare(raw, manifest) == (payload, receipt))
    if sys.argv[1:] == ['--create-local']:
        require(not DEST.exists() and not DEST.is_symlink())
        DEST.mkdir()
        with (DEST / 'source.zip').open('xb') as out:
            require(out.write(payload) == len(payload))
        encoded = (json.dumps(receipt, indent=2) + '\n').encode('ascii')
        with (DEST / 'manifest.json').open('xb') as out:
            require(out.write(encoded) == len(encoded))
        require((DEST / 'source.zip').read_bytes() == payload
                and (DEST / 'manifest.json').read_bytes() == encoded)
    print(json.dumps({'status': 'LOCAL_UPLOAD_PAYLOAD_PASS', 'bytes': len(payload),
                      'sha256': receipt['zipSha256'], 'members': len(receipt['members'])}))


if __name__ == '__main__':
    main()
