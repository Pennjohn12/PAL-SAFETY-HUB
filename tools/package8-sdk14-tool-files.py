"""File-only diagnosis of exact previously approved tool paths; executes no tool.

No subprocess, network, credential access, install, deletion or pin adoption.
Output is bounded labels/statuses, file lengths/digests and package version only.
"""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-tool-files-r01-6043824')
HELPER = Path('/home/jvpanettiere/.pal-p8-sdk14-tools-actas-r01-07bbb01/package8-private-readiness.py')
HELPER_SHA = '8bbb55f325b61d540d0d7466ae2ff233ae2cb9452dab6b862f2fd38120f3fff8'
CLI = Path('/usr/local/node_packages/node_modules/firebase-tools')
PRIVATE = Path('/home/jvpanettiere/.pal-p8-toolchain-node22-8f275be')
CLI_NAMES = (
    'lib/bin/firebase.js', 'lib/deploy/functions/backend.js', 'lib/deploy/functions/checkIam.js',
    'lib/deploy/functions/prepare.js', 'lib/deploy/functions/prepareFunctionsUpload.js',
    'lib/deploy/functions/release/fabricator.js', 'lib/deploy/functions/runtimes/node/index.js',
    'lib/functions/env.js', 'lib/functions/projectConfig.js', 'lib/gcp/cloudfunctionsv2.js', 'package.json',
)
TOOLS = (
    ('NODE', PRIVATE / 'tools/node/bin/node'), ('FIREBASE', CLI / 'lib/bin/firebase.js'),
    ('PNPM', PRIVATE / 'tools/bin/pnpm'), ('GCLOUD', Path('/usr/lib/google-cloud-sdk/bin/gcloud')),
)


def directory(path):
    info = path.lstat()
    if path.resolve(strict=True) != path or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('directory')


def read_regular(path, cap):
    if path.resolve(strict=True) != path:
        raise ValueError('path')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        a = os.fstat(fd)
        if not stat.S_ISREG(a.st_mode) or not 0 < a.st_size <= cap:
            raise ValueError('file')
        raw = os.read(fd, cap + 1)
        b = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_size', 'st_uid', 'st_mode', 'st_mtime_ns', 'st_ctime_ns')
        if any(getattr(a, k) != getattr(b, k) for k in fields) or len(raw) != a.st_size:
            raise ValueError('changed')
        return a, raw
    finally:
        os.close(fd)


def pins(raw):
    if len(raw) != 14667 or hashlib.sha256(raw).hexdigest() != HELPER_SHA:
        raise ValueError('helper bytes')
    tree = ast.parse(raw)
    matches = [n for n in tree.body if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == 'CLI_FILES']
    if len(matches) != 1:
        raise ValueError('pins')
    value = ast.literal_eval(matches[0].value)
    if set(value) != set(CLI_NAMES):
        raise ValueError('pin names')
    return value


def classify(info, raw, expected, uid):
    return {'ownerAllowed': info.st_uid in (0, uid), 'notGroupWorldWritable': not bool(info.st_mode & 0o022),
            'sizeMatches': len(raw) == expected['size'], 'hashMatches': hashlib.sha256(raw).hexdigest() == expected['sha256']}


def package_version(raw):
    try:
        value = json.loads(raw)
        version = value.get('version') if isinstance(value, dict) and value.get('name') == 'firebase-tools' else None
        return version if isinstance(version, str) and re.fullmatch(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', version) else 'UNREPORTED'
    except Exception:
        return 'UNREPORTED'


def main():
    if sys.argv[1:] != ['--inspect-existing-files-only']:
        print('P8_TOOL_FILES_STOP|ARGUMENT'); return 1
    try:
        directory(ROOT); directory(HELPER.parent)
        info, raw = read_regular(HELPER, 14667)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError('helper metadata')
        expected = pins(raw)
    except Exception:
        print('P8_TOOL_FILES_STOP|PROVENANCE'); return 1
    failures = 0
    for i, name in enumerate(CLI_NAMES, 1):
        label = 'CLI_' + str(i)
        try:
            info, raw = read_regular(CLI / name, 1048576)
            flags = classify(info, raw, expected[name], os.getuid())
            print('P8_TOOL_FILE|' + label + '|BYTES=' + str(len(raw)) + '|SHA=' + hashlib.sha256(raw).hexdigest() + '|FLAGS=' + json.dumps(flags, sort_keys=True, separators=(',', ':')))
            if name == 'package.json': print('P8_CLI_PACKAGE_VERSION=' + package_version(raw))
            failures += not all(flags.values())
        except FileNotFoundError:
            failures += 1; print('P8_TOOL_FILE|' + label + '|ABSENT')
        except Exception:
            failures += 1; print('P8_TOOL_FILE|' + label + '|UNVERIFIABLE')
    # Match historical tool_identity's metadata checks, without executing or
    # adopting an executable. No recursive search; known managed links only.
    for label, path in TOOLS:
        try:
            resolved = path.resolve(strict=True)
            if not re.fullmatch(r'/(?:usr|opt|google|home/jvpanettiere)/[A-Za-z0-9_./+-]+', str(resolved)):
                raise ValueError('tool path')
            info = resolved.lstat()
            ok = stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.getuid()) and not info.st_mode & 0o022 and bool(info.st_mode & 0o111) and 0 < info.st_size <= 268435456
            print('P8_TOOL_METADATA|' + label + '|' + ('MATCH' if ok else 'MISMATCH'))
            failures += not ok
        except Exception:
            failures += 1; print('P8_TOOL_METADATA|' + label + '|UNVERIFIABLE')
    print('P8_TOOL_FILES_MISMATCHES=' + str(failures))
    print('P8_TOOL_FILES_COMPLETE_NOT_EXECUTION_APPROVAL')
    return 0 if failures == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
