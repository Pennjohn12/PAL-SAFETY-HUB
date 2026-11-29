"""Prepare isolated offline install cases; preserve original SDK14 cache/evidence."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
WORK = Path(r'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-script-policy-3139c79-r03')
CACHE = Path(r'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-source-sdk14-probe-8de4d9b\state\store')
VERDICT = CACHE.parent / 'cache' / 'lockfile-verified.jsonl'
VERDICT_SHA = '6a01fa95fe82319cef0bd2be176190bd4be8dda575428a91d8a5eda2b18e2ab9'
POLICY = b"\n# Explicitly deny the two reviewed dependency scripts. Unknown scripts still fail.\nstrictDepBuilds: true\nallowBuilds:\n  '@firebase/util@1.15.3': false\n  'protobufjs@7.6.6': false\n"
WORKSPACE_SHA = '05620699a388404bbadbfaeb5e78d72ffd622f6df7e038e97be8b542c2b37894'


def sha(body):
    return hashlib.sha256(body).hexdigest()


def verified_cache():
    # Genuine, unchanged prior pnpm verification, not a fabricated approval.
    # pnpm independently matches the parsed lockfile hash and full policy.
    if VERDICT.is_symlink() or VERDICT.is_junction() or not VERDICT.is_file():
        raise ValueError('verification cache type')
    body = VERDICT.read_bytes()
    if len(body) != 1150 or sha(body) != VERDICT_SHA:
        raise ValueError('verification cache drift')
    return body


def load(name, relative, pin):
    path = ROOT / relative
    body = path.read_bytes()
    if sha(body) != pin:
        raise ValueError('helper pin')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sources():
    manifest = json.loads((ROOT / 'output/package8-sdk14-disabled-4cc931d/manifest.json').read_text())
    if manifest['archiveSha256'] != 'e8f065697bb00ffcbd649d569a7d2b449eaca063401c5ede1b8bf0fc7c243a22' or len(manifest['files']) != 18:
        raise ValueError('historical manifest')
    values = {}
    for item in manifest['files']:
        name = item['path']
        if name == 'firebase.employee-link.staging.json':
            continue
        if not name.startswith('functions-employee-link/') or len(Path(name).parts) != 2:
            raise ValueError('source path')
        path = ROOT / name
        if path.is_symlink() or not path.is_file():
            raise ValueError('source type')
        body = path.read_bytes()
        if path.name == 'pnpm-workspace.yaml':
            if sha(body) != WORKSPACE_SHA:
                raise ValueError('workspace pin')
            old = body.replace(b'\r\n', b'\n').removesuffix(POLICY)
            if item['sha256'] not in (sha(old), sha(old.replace(b'\n', b'\r\n'))):
                raise ValueError('only deny policy may differ')
        elif len(body) != item['bytes'] or sha(body) != item['sha256']:
            raise ValueError('source drift')
        values[path.name] = body
    if len(values) != 17:
        raise ValueError('source count')
    package = json.loads(values['package.json'])
    if set(package['scripts']) != {'lint', 'audit:prod'}:
        raise ValueError('root lifecycle scripts')
    return values


def cache_manifest():
    if CACHE.is_symlink() or not CACHE.is_dir():
        raise ValueError('cache root')
    entries = []
    # pnpm's projects directory contains a junction to the old installation.
    # Never traverse or copy it. Only content files and the index belong here.
    version = CACHE / 'v11'
    if version.is_symlink() or version.is_junction() or not version.is_dir():
        raise ValueError('cache version root')
    if {p.name for p in version.iterdir()} != {'files', 'projects', 'index.db'}:
        raise ValueError('cache root entries')
    files = version / 'files'
    if files.is_symlink() or files.is_junction() or not files.is_dir():
        raise ValueError('cache files root')
    for path in sorted([version / 'index.db', *files.rglob('*')]):
        if path.is_symlink() or path.is_junction():
            raise ValueError('cache links')
        if path.is_file():
            if path.stat().st_size > 16 * 1024 * 1024:
                raise ValueError('cache file bound')
            body = path.read_bytes()
            entries.append({'path': path.relative_to(CACHE).as_posix(), 'size': len(body), 'sha256': sha(body)})
        elif not path.is_dir():
            raise ValueError('cache type')
    if not 1 <= len(entries) <= 10000 or sum(e['size'] for e in entries) > 150 * 1024 * 1024:
        raise ValueError('cache bound')
    return entries


def main():
    if sys.argv[1:] == ['--verify-preservation']:
        prior = json.loads((WORK / 'cache-before.json').read_text())
        if cache_manifest() != prior:
            raise ValueError('old cache changed')
        verified_cache()
        sources()
        print('P8_SCRIPT_POLICY_PRESERVATION_PASS')
        return
    if sys.argv[1:] == ['--verify-prepared']:
        values = sources()
        extractor = load('p8_extract', 'tools/package8-current-source-extract.py', '4d2e443111aba7832a0e977c99f8ed1444bbb50b1abf543edc777ef08f3c652a')
        pnpm = extractor.load_reader().pnpm_values()
        baseline = dict(values)
        baseline['pnpm-workspace.yaml'] = values['pnpm-workspace.yaml'].replace(b'\r\n', b'\n').removesuffix(POLICY)
        for directory, expected in (('pnpm', pnpm), ('candidate', values), ('negative-unreviewed', baseline)):
            root = WORK / directory
            files = [p for p in root.rglob('*') if p.is_file()]
            if {p.relative_to(root).as_posix() for p in files} != set(expected):
                raise ValueError('prepared member set')
            for path in root.rglob('*'):
                if path.is_symlink() or path.is_junction():
                    raise ValueError('prepared link')
            for path in files:
                if path.read_bytes() != expected[path.relative_to(root).as_posix()]:
                    raise ValueError('prepared bytes')
        print('P8_SCRIPT_POLICY_PREPARED_PASS')
        return
    if sys.argv[1:] != ['--prepare'] or WORK.is_symlink() or not WORK.is_dir():
        raise ValueError('invocation')
    values = sources()
    extractor = load('p8_extract', 'tools/package8-current-source-extract.py', '4d2e443111aba7832a0e977c99f8ed1444bbb50b1abf543edc777ef08f3c652a')
    reader = extractor.load_reader()
    pnpm = reader.pnpm_values()
    extractor.create_tree(WORK / 'pnpm', pnpm)
    extractor.create_tree(WORK / 'candidate', values)
    baseline = dict(values)
    baseline['pnpm-workspace.yaml'] = values['pnpm-workspace.yaml'].replace(b'\r\n', b'\n').removesuffix(POLICY)
    extractor.create_tree(WORK / 'negative-unreviewed', baseline)
    before = cache_manifest()
    verdict = verified_cache()
    with (WORK / 'cache-before.json').open('x', encoding='utf-8') as stream:
        json.dump(before, stream, sort_keys=True)
    destination = WORK / 'state' / 'store'
    if any(destination.iterdir()):
        raise ValueError('nonempty new store')
    with (WORK / 'state' / 'cache' / 'lockfile-verified.jsonl').open('xb') as stream:
        stream.write(verdict)
    for entry in before:
        source = CACHE / entry['path']
        body = source.read_bytes()
        if len(body) != entry['size'] or sha(body) != entry['sha256']:
            raise ValueError('cache changed during copy')
        target = destination / entry['path']
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream:
            stream.write(body)
    # The final --verify-preservation rehashes the original after both installs.
    print('P8_SCRIPT_POLICY_PREPARE_PASS')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('P8_SCRIPT_POLICY_PREPARE_STOP')
        raise SystemExit(1)
