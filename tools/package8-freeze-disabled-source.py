"""Create a deterministic local deployment archive from one fixed Git checkpoint."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE_COMMIT = 'ed7ca0fbda4a7fb7a259f77391be4419aa465330'
FILES = tuple(sorted(['firebase.employee-link.staging.json'] + ['functions-employee-link/' + name for name in (
    '.env.pal-safety-hub-staging', 'activation-mode.js', 'callable-error.js',
    'employee-link-policy.js', 'employee-link-production-binding.js', 'employee-link-service.js',
    'employee-link-transaction-adapter.js', 'endpoint-handlers.js', 'guarded-dispatch.js',
    'index.js', 'package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml')]))

def sha(value):
    return hashlib.sha256(value).hexdigest()

def source_files():
    values = {}
    for name in FILES:
        raw = subprocess.run(['git', 'show', SOURCE_COMMIT + ':' + name], cwd=ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=15).stdout
        if not raw or len(raw) > 1048576 or (ROOT / name).read_bytes() != raw:
            raise ValueError('source differs from frozen commit: ' + name)
        values[name] = raw
    config = json.loads(values['firebase.employee-link.staging.json'])
    if set(config) != {'functions'} or len(config['functions']) != 1:
        raise ValueError('expanded deployment config')
    codebase = config['functions'][0]
    if codebase['source'] != 'functions-employee-link' or codebase['codebase'] != 'employee-link-v1' or codebase['runtime'] != 'nodejs22':
        raise ValueError('wrong codebase')
    env = values['functions-employee-link/.env.pal-safety-hub-staging'].decode().splitlines()
    if env != ['PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT=pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com', 'PAL_EMPLOYEE_LINK_ACTIVATION_MODE=disabled']:
        raise ValueError('unexpected environment')
    return values

def archive(values):
    if set(values) != set(FILES):
        raise ValueError('unexpected file set')
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w', format=tarfile.USTAR_FORMAT) as out:
        for name in FILES:
            member = tarfile.TarInfo(name)
            member.size = len(values[name])
            member.mode = 0o600
            member.uid = member.gid = member.mtime = 0
            out.addfile(member, io.BytesIO(values[name]))
    return gzip.compress(buffer.getvalue(), compresslevel=9, mtime=0)

def main():
    values = source_files()
    payload = archive(values)
    manifest = {'sourceCommit': SOURCE_COMMIT, 'archiveBytes': len(payload), 'archiveSha256': sha(payload),
        'files': [{'path': name, 'bytes': len(values[name]), 'sha256': sha(values[name])} for name in FILES]}
    destination = ROOT / 'output' / 'package8-disabled-ed7ca0f'
    destination.mkdir(parents=True, exist_ok=False)
    (destination / 'source.tgz').write_bytes(payload)
    (destination / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    assert (destination / 'source.tgz').read_bytes() == payload
    print(json.dumps(manifest, indent=2))

if __name__ == '__main__':
    main()
