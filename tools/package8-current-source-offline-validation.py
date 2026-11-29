"""One-shot, local-only Package 8 source/install/discovery validation."""
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
PYTHON = Path(r'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe')
PYTHON_PIN = (107312, 'b847bb9f4e48c19f585c8bf7d8b355f3f8c6d2125717ece9c9d7e16fb9f09de8')
NODE = Path(r'C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe')
NODE_RESOLVED = Path(r'C:\Users\JVPAN\AppData\Local\Packages\OpenAI.Codex_2p2nqsd0c76g0\LocalCache\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe')
NODE_PIN = (86997320, '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')
SOURCE_ARCHIVE = ROOT / 'output' / 'package8-disabled-4886cde' / 'source.tgz'
SOURCE_ARCHIVE_PIN = (47520, '0a266214c79599a0ee6ac239f6b45905bd3a60d60a6b751b0cb734389a666344')
SOURCE_MANIFEST = ROOT / 'PAL_CONTROL' / 'PACKAGE_8_DISABLED_CURRENT_SOURCE_MANIFEST.json'
SOURCE_MANIFEST_PIN = (4760, '62c3e2eb1013ac2b9fce03ee28eb481738c6f3bb1c21b5ca20e53752770348e0')
PNPM_ARCHIVE = ROOT / 'output' / 'package8-private-toolchain-8f275be' / 'pnpm-11.19.0.tgz'
PNPM_ARCHIVE_PIN = (8776044, 'b9e49603540d04107b98e93917a30e6114970d403c23e40309a44ea9c2bca7fd')
PNPM_MANIFEST = ROOT / 'output' / 'package8-private-toolchain-8f275be' / 'pnpm-files.json'
PNPM_MANIFEST_PIN = (130612, '2fc10013c08b69ab483a1863a35c2c35cb3507846ad46d9f96fe6eefa5b8e66c')
PNPM_ENTRY_PIN = (1464, 'ff3224d46b47fbb24a7e9fe15fededef7e00892d07d4e376b6762d4899906bfd')
PNPM_BUNDLE_PIN = (12911929, '43695da62d5a62e0550977425ed39507f68d6f6c3390079ae8a33557f3dec989')
WORKSPACE = Path(r'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-source-offline-afa0527')
CACHE_LINKS = Path(r'C:\Users\JVPAN\AppData\Local\pnpm\store\v11\links')
EXPECTED_EXPORTS = (
    'approveEmployeeLinkV1', 'createEmployeeLinkPendingV1',
    'getMyLinkedEmployeeCenterV2', 'relinkEmployeeIdentityV1',
    'resumeMyEmployeeLinkOperationV1', 'revokeEmployeeLinkV1',
    'submitLinkedEmployeeFieldFormV2',
)


def sha(value):
    return hashlib.sha256(value).hexdigest()


def read_pinned(path, pin, resolved=None):
    expected_resolved = path if resolved is None else resolved
    if path.resolve(strict=True) != expected_resolved or path.is_symlink() or not path.is_file():
        raise ValueError('file provenance')
    before = path.stat()
    if before.st_size != pin[0]:
        raise ValueError('file size')
    body = path.read_bytes()
    after = path.stat()
    signature = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_size,
                              item.st_mtime_ns, item.st_ctime_ns)
    if signature(before) != signature(after) or len(body) != pin[0] or sha(body) != pin[1]:
        raise ValueError('file bytes')
    return body


def safe_name(name, prefix):
    if (not isinstance(name, str) or not name.startswith(prefix) or '\\' in name or
            ':' in name or '//' in name):
        raise ValueError('archive name')
    relative = name[len(prefix):]
    path = PurePosixPath(relative)
    reserved = {'CON', 'PRN', 'AUX', 'NUL'} | {
        prefix + str(number) for prefix in ('COM', 'LPT') for number in range(1, 10)
    }
    if (not relative or path.is_absolute() or '..' in path.parts or
            any(not part or part.endswith(('.', ' ')) or part.split('.')[0].upper() in reserved
                for part in path.parts)):
        raise ValueError('archive traversal')
    return path.as_posix()


def validated_files(archive_body, prefix, expected):
    values = {}
    with tarfile.open(fileobj=io.BytesIO(archive_body), mode='r:gz') as archive:
        members = archive.getmembers()
        if len(members) != len(expected):
            raise ValueError('archive count')
        for member in members:
            relative = safe_name(member.name, prefix)
            if relative in values or relative not in expected or not member.isfile() or member.pax_headers:
                raise ValueError('archive member')
            item = expected[relative]
            if member.size != item['size']:
                raise ValueError('archive member size')
            body = archive.extractfile(member).read(item['size'] + 1)
            if len(body) != item['size'] or sha(body) != item['sha256']:
                raise ValueError('archive member bytes')
            values[relative] = body
    if set(values) != set(expected):
        raise ValueError('archive member set')
    return values


def source_values():
    archive_body = read_pinned(SOURCE_ARCHIVE, SOURCE_ARCHIVE_PIN)
    manifest_body = read_pinned(SOURCE_MANIFEST, SOURCE_MANIFEST_PIN)
    manifest = json.loads(manifest_body)
    if (manifest.get('format') != 'pal-package8-disabled-source-v2' or
            manifest.get('sourceCommit') != '4886cdeaaed0ca256746e2e7ce0386a868a382ea' or
            manifest.get('pnpmVersion') != '11.19.0' or
            tuple(manifest.get('callableExports', ())) != EXPECTED_EXPORTS or
            manifest.get('archiveBytes') != SOURCE_ARCHIVE_PIN[0] or
            manifest.get('archiveSha256') != SOURCE_ARCHIVE_PIN[1]):
        raise ValueError('source manifest')
    expected = {}
    for item in manifest.get('files', ()):
        if set(item) != {'path', 'bytes', 'sha256'} or item['path'] in expected:
            raise ValueError('source manifest files')
        expected[item['path']] = {'size': item['bytes'], 'sha256': item['sha256']}
    return validated_files(archive_body, '', expected), manifest


def pnpm_values():
    archive_body = read_pinned(PNPM_ARCHIVE, PNPM_ARCHIVE_PIN)
    manifest_body = read_pinned(PNPM_MANIFEST, PNPM_MANIFEST_PIN)
    expected = json.loads(manifest_body)
    if not isinstance(expected, dict) or len(expected) != 891:
        raise ValueError('pnpm manifest')
    for name, item in expected.items():
        if (set(item) != {'size', 'sha256'} or type(item['size']) is not int or
                item['size'] < 0 or not isinstance(item['sha256'], str) or len(item['sha256']) != 64):
            raise ValueError('pnpm manifest item')
        safe_name('package/' + name, 'package/')
    if expected.get('bin/pnpm.mjs') != {'size': PNPM_ENTRY_PIN[0], 'sha256': PNPM_ENTRY_PIN[1]}:
        raise ValueError('pnpm entry pin')
    if expected.get('dist/pnpm.mjs') != {'size': PNPM_BUNDLE_PIN[0], 'sha256': PNPM_BUNDLE_PIN[1]}:
        raise ValueError('pnpm bundle pin')
    package = expected.get('package.json')
    if package != {'size': 2349, 'sha256': '862525b82c79860ed1a196dd2e08d1543a444fc9118474a5c4f581644290d892'}:
        raise ValueError('pnpm package pin')
    values = validated_files(archive_body, 'package/', expected)
    package_json = json.loads(values['package.json'])
    if (package_json.get('version') != '11.19.0' or
            package_json.get('bin', {}).get('pnpm') != 'bin/pnpm.mjs' or
            package_json.get('engines', {}).get('node') != '>=22.13' or
            package_json.get('os') is not None):
        raise ValueError('pnpm compatibility')
    return values


def link_tree_inventory():
    if (CACHE_LINKS.resolve(strict=True) != CACHE_LINKS or CACHE_LINKS.is_symlink() or not CACHE_LINKS.is_dir()):
        raise ValueError('cache root')
    targets = {
        '@google-cloud/functions-framework': ('5.0.5', CACHE_LINKS / '@google-cloud' / 'functions-framework'),
        'firebase-admin': ('12.7.0', CACHE_LINKS / '@' / 'firebase-admin'),
        'firebase-functions': ('6.6.0', CACHE_LINKS / '@' / 'firebase-functions'),
    }
    observed = {name: [] for name in targets}
    for package_name, (version, package_root) in targets.items():
        if not package_root.exists():
            if package_root.is_symlink():
                raise ValueError('cache package link')
            continue
        version_root = package_root / version
        if (package_root.is_symlink() or not package_root.is_dir() or
                version_root.is_symlink() or not version_root.is_dir()):
            raise ValueError('cache package root')
        visited = 0
        for directory, directories, files in os.walk(version_root, topdown=True, followlinks=False):
            base = Path(directory)
            for name in directories:
                if (base / name).is_symlink():
                    raise ValueError('cache directory link')
            for name in files:
                visited += 1
                if visited > 4096:
                    raise ValueError('cache package file cap')
                path = base / name
                if path.is_symlink() or not path.is_file():
                    raise ValueError('cache file type')
                if name != 'package.json':
                    continue
                before = path.stat()
                if before.st_size < 2 or before.st_size > 262144:
                    continue
                try:
                    body = path.read_bytes()
                    after = path.stat()
                    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
                        raise ValueError('cache changed')
                    package = json.loads(body)
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if package.get('name') == package_name and package.get('version') == version:
                    observed[package_name].append(sha(body))
    counts = {name: len(values) for name, values in observed.items()}
    evidence = '\n'.join(
        name + '|' + targets[name][0] + '|' + str(counts[name]) + '|' + ','.join(sorted(observed[name]))
        for name in sorted(targets))
    return counts, sha(evidence.encode('utf-8'))


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    stage = 'PROVENANCE'
    try:
        if argv != ['--approved-readonly-link-tree-inventory']:
            raise ValueError('approval argument')
        if Path(sys.executable).resolve(strict=True) != PYTHON or sys.version_info[:3] != (3, 12, 14):
            raise ValueError('python runtime')
        read_pinned(PYTHON, PYTHON_PIN)
        read_pinned(NODE, NODE_PIN, NODE_RESOLVED)
        source_values()
        pnpm_values()
        if WORKSPACE.exists() or WORKSPACE.is_symlink():
            raise ValueError('workspace occupied')
        stage = 'LINK_TREE_INVENTORY'
        counts, digest = link_tree_inventory()
        for name in sorted(counts):
            print('P8_CURRENT_SOURCE_LINK_TREE|' + name + '|COUNT=' + str(counts[name]))
        print('P8_CURRENT_SOURCE_LINK_TREE_INVENTORY_SHA=' + digest)
        print('P8_CURRENT_SOURCE_LINK_TREE_INVENTORY_PASS')
        if any(counts[name] != 1 for name in counts):
            print('P8_CURRENT_SOURCE_LINK_TREE_SEED_REQUIRED')
            return 2
        print('P8_CURRENT_SOURCE_LINK_TREE_DIRECT_PRESENT_FULL_CLOSURE_UNPROVEN')
        return 3
    except Exception:
        print('P8_CURRENT_SOURCE_LINK_TREE_INVENTORY_STOP|' + stage)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
