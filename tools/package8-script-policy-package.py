"""Separate deterministic local candidate; never replace an old upload/archive."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / 'output/package8-script-policy-3139c79'
OLD = ROOT / 'output/package8-sdk14-upload-a42fda1/source.zip'


def digest(value):
    return hashlib.sha256(value).hexdigest()


def prepare():
    spec = importlib.util.spec_from_file_location('p8_policy_source', ROOT / 'tools/package8-script-policy-prepare.py')
    policy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(policy)
    current = policy.sources()
    raw = OLD.read_bytes()
    if digest(raw) != '57492250653291819b2c02d778defb5f25797c8299106e7deae85845f7e8a30c':
        raise ValueError('historical zip')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        if len(archive.namelist()) != 17 or set(archive.namelist()) != set(current):
            raise ValueError('member set')
        differences = {name for name in current if archive.read(name) != current[name]}
    if differences != {'pnpm-workspace.yaml'}:
        raise ValueError('only workspace policy may change')
    manifest = json.loads((ROOT / 'output/package8-sdk14-disabled-4cc931d/manifest.json').read_text())
    config = next(e for e in manifest['files'] if e['path'] == 'firebase.employee-link.staging.json')
    if digest((ROOT / config['path']).read_bytes()) != config['sha256']:
        raise ValueError('deployment config drift')
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        for name, body in sorted(current.items()):
            member = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | 0o600) << 16
            member.compress_type = zipfile.ZIP_STORED
            archive.writestr(member, body)
    payload = out.getvalue()
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        if archive.testzip() is not None or archive.namelist() != sorted(current):
            raise ValueError('zip verification')
        if any(archive.read(name) != body for name, body in current.items()):
            raise ValueError('zip content')
    receipt = {
        'scope': 'LOCAL_DENY_ONLY_CANDIDATE_NOT_UPLOADED',
        'oldZipSha256': digest(raw), 'zipSha256': digest(payload), 'zipBytes': len(payload),
        'changedMembers': sorted(differences), 'configurationSha256': config['sha256'],
        'members': [{'path': name, 'bytes': len(body), 'sha256': digest(body)} for name, body in sorted(current.items())],
        'limits': 'No upload, effective permissions, cloud build, deployment or production credit. Historical runners/manifests remain immutable and do not authorize this new payload.'
    }
    return payload, receipt


def main():
    if sys.argv[1:] != ['--create-local'] or DEST.exists() or DEST.is_symlink():
        raise ValueError('create-only boundary')
    payload, receipt = prepare()
    if prepare() != (payload, receipt):
        raise ValueError('nondeterministic')
    DEST.mkdir()
    with (DEST / 'source.zip').open('xb') as stream:
        stream.write(payload)
    with (DEST / 'manifest.json').open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(json.dumps(receipt, indent=2) + '\n')
    if (DEST / 'source.zip').read_bytes() != payload:
        raise ValueError('readback')
    print(json.dumps({'status': 'LOCAL_POLICY_PACKAGE_PASS', 'zipBytes': len(payload), 'zipSha256': digest(payload), 'members': len(receipt['members'])}))


if __name__ == '__main__':
    main()
