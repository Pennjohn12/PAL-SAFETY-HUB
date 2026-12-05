"""Prepare/verify a fresh, offline-only SDK environment. Never install or clean up."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys

REPO = Path(__file__).resolve().parents[1]
ROOT = Path(r'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-field-read-sdk14-r05')
CACHE = Path(r'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-source-sdk14-probe-8de4d9b\state\store')
POLICY_CACHE = CACHE.parent / 'cache/lockfile-verified.jsonl'
POLICY_PIN = (1150, '6a01fa95fe82319cef0bd2be176190bd4be8dda575428a91d8a5eda2b18e2ab9')
HISTORY_PIN = (None, '941ca2935b8a17ab01e758f9b956a430563f053a8a6c299b625d630dc409c1ed')
INPUTS = {
    'package.json': (409, 'd2a7bc51d10d06766b462273f0c5e6b5c3aa688ae616b5f9792b0bac0f0fe419'),
    'pnpm-lock.yaml': (76272, '15d0c1745b658d311c4b3d41662af450f93843871b4a102fbd1e9527fba0e48a'),
    'pnpm-workspace.yaml': (300, '05620699a388404bbadbfaeb5e78d72ffd622f6df7e038e97be8b542c2b37894'),
}


def digest(body):
    return hashlib.sha256(body).hexdigest()


def pinned(path, pin):
    if path.is_symlink() or path.is_junction() or not path.is_file():
        raise ValueError('file')
    body = path.read_bytes()
    if (len(body), digest(body)) != pin:
        raise ValueError('pin')
    return body


def reviewed_policy_cache():
    # Copy genuine historical bytes, never synthesize/normalize cache claims.
    history = REPO / 'PAL_CONTROL/PACKAGE_8_SCRIPT_POLICY_LOCAL_2026_10_20.json'
    if history.is_symlink() or history.is_junction() or not history.is_file():
        raise ValueError('policy history')
    raw = history.read_bytes()
    if digest(raw) != HISTORY_PIN[1]:
        raise ValueError('policy history pin')
    record = json.loads(raw)
    run = record['verifiedLocalRun']
    cache = run['verificationCache']
    if (run['exit'] != 0 or run['candidateInstallPassed'] is not True
            or cache['bytes'] != POLICY_PIN[0] or cache['sha256'] != POLICY_PIN[1]
            or cache['securityBypassFlagsUsed'] is not False
            or record['sourceChange']['sha256'] != INPUTS['pnpm-workspace.yaml'][1]
            or record['sourceChange']['packageAndLockUnchanged'] is not True):
        raise ValueError('policy history binding')
    for directory in (CACHE.parent.parent, CACHE.parent, POLICY_CACHE.parent):
        if directory.is_symlink() or directory.is_junction() or not directory.is_dir():
            raise ValueError('policy cache parent')
    return pinned(POLICY_CACHE, POLICY_PIN)


def load_reader():
    path = REPO / 'tools/package8-current-source-offline-validation.py'
    pinned(path, (11237, '49b6335c21cf94cb341c0efdfe51fef564dd4dc94d9d1a00c5d7a23ccbac2248'))
    spec = importlib.util.spec_from_file_location('p8_pinned_pnpm_reader', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_new(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(body)
    if path.is_symlink() or path.read_bytes() != body:
        raise ValueError('write')


def valid_relative(name):
    parts = name.split('/')
    return bool(name) and not name.startswith('/') and all(
        part not in ('', '.', '..') and '\\' not in part and ':' not in part for part in parts)


def cache_inventory(root):
    if root.is_symlink() or root.is_junction() or not root.is_dir():
        raise ValueError('cache root')
    result = []
    size = 0
    entries = 0
    for parent, dirs, files in os.walk(root, followlinks=False):
        entries += len(dirs) + len(files)
        if entries > 20000 or len(Path(parent).relative_to(root).parts) > 32:
            raise ValueError('cache count')
        for name in sorted(dirs + files):
            path = Path(parent) / name
            if path.is_symlink() or path.is_junction():
                raise ValueError('cache link')
        for name in sorted(files):
            path = Path(parent) / name
            relative = path.relative_to(root).as_posix()
            if not valid_relative(relative) or not path.is_file():
                raise ValueError('cache path')
            size += path.stat().st_size
            result.append((relative, path.stat().st_size))
            if len(result) > 20000 or size > 268435456:
                raise ValueError('cache bound')
    if not result:
        raise ValueError('cache empty')
    return sorted(result)


def prepare():
    if ROOT.is_symlink() or not ROOT.is_dir() or (ROOT / 'payload').exists():
        raise ValueError('fresh secured root')
    inputs = {name: pinned(REPO / 'functions-employee-link' / name, pin) for name, pin in INPUTS.items()}
    policy = reviewed_policy_cache()
    # Validate the complete portable tool archive with the existing pinned reader.
    pnpm = load_reader().pnpm_values()
    cached = cache_inventory(CACHE)
    cache_manifest = []
    for relative, length in cached:
        path = CACHE.joinpath(*relative.split('/'))
        body = path.read_bytes()
        if len(body) != length or path.is_symlink():
            raise ValueError('cache changed')
        write_new(ROOT / 'store' / relative, body)
        cache_manifest.append({'path': relative, 'bytes': length, 'sha256': digest(body)})
    for name, body in pnpm.items():
        if not valid_relative(name):
            raise ValueError('pnpm path')
        write_new(ROOT / 'payload/tools/pnpm' / name, body)
    for name, body in inputs.items():
        write_new(ROOT / 'payload/functions-employee-link' / name, body)
    write_new(ROOT / 'cache/lockfile-verified.jsonl', policy)
    if reviewed_policy_cache() != policy:
        raise ValueError('original policy cache changed')
    # Prove that the old store still contains the bytes copied before manager use.
    for entry in cache_manifest:
        if digest((CACHE / entry['path']).read_bytes()) != entry['sha256']:
            raise ValueError('original cache changed')
    write_new(ROOT / 'cache-copy-manifest.json', json.dumps(cache_manifest, sort_keys=True).encode())
    for name in ('empty.npmrc', 'empty-global.npmrc'):
        write_new(ROOT / name, b'')
    print('P8_FIELD_SDK_PREPARE_PASS')


def verify():
    source = ROOT / 'payload/functions-employee-link'
    for name, pin in INPUTS.items():
        pinned(source / name, pin)
    sdk = source / 'node_modules/firebase-admin/package.json'
    if not sdk.resolve(strict=True).is_relative_to(ROOT.resolve(strict=True)):
        raise ValueError('sdk escaped root')
    metadata = json.loads(sdk.read_bytes())
    if (metadata.get('name'), metadata.get('version')) != ('firebase-admin', '14.5.0'):
        raise ValueError('sdk version')
    write_new(ROOT / 'sdk-input-verification.json', json.dumps({
        'status': 'FROZEN_INPUTS_AND_ADMIN14_METADATA_PASS_NOT_RUNTIME_AUDIT',
        'inputs': {name: {'bytes': pin[0], 'sha256': pin[1]} for name, pin in INPUTS.items()},
        'sdkMetadataSha256': digest(sdk.read_bytes()),
    }, sort_keys=True).encode())
    print('P8_FIELD_SDK_VERIFY_PASS')


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['--prepare-exact-secured-root']:
            prepare()
        elif sys.argv[1:] == ['--verify-exact-installed-inputs']:
            verify()
        else:
            raise ValueError('arguments')
    except Exception:
        print('P8_FIELD_SDK_PREPARE_OR_VERIFY_STOP')
        sys.exit(1)
