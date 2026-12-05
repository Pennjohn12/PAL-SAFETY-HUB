"""Create a separate byte-exact local SDK14 source archive; no network or cleanup."""
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = '4cc931df125011be93f09e66d16739542a3736da'
PINS = {
    'package.json': 'd2a7bc51d10d06766b462273f0c5e6b5c3aa688ae616b5f9792b0bac0f0fe419',
    'pnpm-workspace.yaml': 'e09a31d12a6155ee53cd046a4f63372f42f9f2b054542dcce585eef863010235',
    'pnpm-lock.yaml': '15d0c1745b658d311c4b3d41662af450f93843871b4a102fbd1e9527fba0e48a',
}

def digest(body):
    return hashlib.sha256(body).hexdigest()

def main():
    spec = importlib.util.spec_from_file_location('historical_contract', ROOT / 'tools/package8-freeze-current-disabled-source.py')
    contract = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(contract)
    values = {}
    for name in contract.FILES:
        path = ROOT / name
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 1048576:
            raise ValueError('source type or size')
        body = path.read_bytes()
        committed = subprocess.run(['git', 'show', SOURCE + ':' + name], cwd=ROOT, check=True, capture_output=True, timeout=15).stdout
        if body.replace(b'\r\n', b'\n') != committed.replace(b'\r\n', b'\n'):
            raise ValueError('source content differs from adoption commit')
        if path.name in PINS and digest(body) != PINS[path.name]:
            raise ValueError('audited dependency byte mismatch')
        values[name] = body
    js, external, exports = contract.scan_contract(values)
    # Reuse unchanged metadata validation without rewriting its historical SDK assumptions.
    historical = {name: contract.git_bytes(name) for name in contract.FILES}
    for name in contract.CONFIG_FILES:
        if Path(name).name not in PINS and values[name] != historical[name]:
            raise ValueError('config or disabled environment drift')
    contract.validate_metadata(historical)
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode='w', format=tarfile.USTAR_FORMAT) as out:
        for name in contract.FILES:
            member = tarfile.TarInfo(name)
            member.size = len(values[name])
            member.mode = 0o600
            out.addfile(member, io.BytesIO(values[name]))
    compressed = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=compressed, mtime=0, compresslevel=9) as out:
        out.write(tar.getvalue())
    payload = compressed.getvalue()
    with tarfile.open(fileobj=io.BytesIO(payload), mode='r:gz') as archive:
        if archive.getnames() != list(contract.FILES):
            raise ValueError('archive members')
        for member in archive:
            if not member.isfile() or archive.extractfile(member).read() != values[member.name]:
                raise ValueError('archive bytes')
    manifest = {
        'format': 'pal-package8-sdk14-disabled-source-v1', 'sourceCommit': SOURCE,
        'bytePolicy': 'Exact audited working-tree bytes; Git may normalize CRLF. Compare normalized content to sourceCommit, but use these hashes for transfer.',
        'archiveBytes': len(payload), 'archiveSha256': digest(payload),
        'javascriptClosure': list(js), 'externalRequires': list(external), 'callableExports': list(exports),
        'files': [{'path': name, 'bytes': len(values[name]), 'sha256': digest(values[name])} for name in contract.FILES],
        'limits': 'Local archive only. No authenticated SDK, emulator, cloud-build or deployment credit.',
    }
    destination = ROOT / 'output/package8-sdk14-disabled-4cc931d'
    if destination.exists() or destination.is_symlink():
        raise ValueError('destination exists; no overwrite')
    destination.mkdir()
    with (destination / 'source.tgz').open('xb') as out:
        out.write(payload)
    with (destination / 'manifest.json').open('x', encoding='utf-8', newline='\n') as out:
        out.write(json.dumps(manifest, indent=2) + '\n')
    if (destination / 'source.tgz').read_bytes() != payload:
        raise ValueError('archive readback')
    print(json.dumps({'status': 'LOCAL_ARCHIVE_PASS', 'bytes': len(payload), 'sha256': digest(payload), 'members': len(values)}))

if __name__ == '__main__':
    main()
