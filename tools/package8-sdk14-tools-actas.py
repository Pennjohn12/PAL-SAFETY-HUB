"""One separately approved tool-provenance/ActAs check. Never a release gate.

Reuses pinned historical helpers without executing their mains. No install,
deployment, IAM grant, impersonation, application-data read, retry or cleanup.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types
import urllib.request

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-tools-actas-r01-07bbb01')
CONTEXT_ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-build-context-r01-9e33b34')
TRANSPORT_ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-readiness-r03-be866c5')
PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
ACCOUNT = 'jvpanettiere@gmail.com'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
PINS = {
    'private': (ROOT / 'package8-private-readiness.py', 14667, '8bbb55f325b61d540d0d7466ae2ff233ae2cb9452dab6b862f2fd38120f3fff8'),
    'context': (CONTEXT_ROOT / 'package8-sdk14-build-context.py', 12899, '2570397bf4dfd37d7becb2e7a5401e26fae6c28df5a764dbe5aca9d3ad648216'),
    'transport': (TRANSPORT_ROOT / 'package8-disabled-readback-diagnostic.py', 13766, '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9'),
}


def directory(path):
    info = path.lstat()
    if path.resolve(strict=True) != path or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('directory')


def load_helpers():
    directory(ROOT)
    if {p.name for p in ROOT.iterdir()} != {'package8-sdk14-tools-actas.py', 'package8-private-readiness.py'}:
        raise ValueError('names')
    modules = {}
    for label, (path, size, sha) in PINS.items():
        directory(path.parent)
        if path.resolve(strict=True) != path:
            raise ValueError('path')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size != size:
                raise ValueError('metadata')
            raw = os.read(fd, size + 1)
            after = os.fstat(fd)
            fields = ('st_dev', 'st_ino', 'st_size', 'st_uid', 'st_mode', 'st_mtime_ns', 'st_ctime_ns')
            if any(getattr(before, k) != getattr(after, k) for k in fields) or len(raw) != size or hashlib.sha256(raw).hexdigest() != sha:
                raise ValueError('bytes')
        finally:
            os.close(fd)
        module = types.ModuleType('verified_' + label)
        module.__file__ = str(path)
        exec(compile(raw, str(path), 'exec'), module.__dict__)
        modules[label] = module
    modules['transport'].ROOT = ROOT
    return modules


def main():
    if sys.argv[1:] != ['--read-only-tools-actas']:
        print('P8_TOOLS_ACTAS_STOP|ARGUMENT')
        return 1
    stage = 'LOCAL_PROVENANCE'
    token = None
    raw = None
    try:
        modules = load_helpers()
        private, context, transport = (modules[k] for k in ('private', 'context', 'transport'))
        stage = 'PRIVATE_TOOLCHAIN'
        private.verify_private()
        stage = 'CLI_INTEGRITY'
        private.verify_cli()
        # Inspect exact executable metadata without printing paths/owners/hashes.
        for name in ('node', 'firebase', 'pnpm', 'gcloud'):
            private.tool_identity(name)
        stage = 'VERSIONS'
        for name, expected in [('node', b'v22.23.2\n'), ('firebase', b'15.28.1\n'), ('pnpm', b'11.19.0\n')]:
            if private.run(['--version'], 256, name) != expected:
                raise ValueError('version')
        print('P8_TOOLS_PROVENANCE_VERSIONS_PASS')
        stage = 'ACCOUNT'
        if transport.command([GCLOUD, 'auth', 'list', '--filter=status:ACTIVE', '--format=value(account)', '--project=' + PROJECT], 256) != (ACCOUNT + '\n').encode():
            raise ValueError('account')
        common = ['--project=' + PROJECT, '--account=' + ACCOUNT]
        stage = 'CONTEXT'
        context.require_standard_context(json.loads(transport.command([GCLOUD, 'config', 'list', *common, '--format=json'], 2097152)))
        stage = 'PROJECT'
        project = json.loads(transport.command([GCLOUD, 'projects', 'describe', PROJECT, *common, '--format=json'], 2097152))
        if not isinstance(project, dict) or project.get('projectId') != PROJECT or str(project.get('projectNumber')) != NUMBER or project.get('lifecycleState') != 'ACTIVE':
            raise ValueError('project')
        stage = 'TOKEN'
        raw = transport.command([GCLOUD, 'auth', 'print-access-token', *common], 4096)
        if not re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,4095}\n', raw):
            raise ValueError('token')
        token = raw[:-1].decode('ascii')
        raw = None
        stage = 'RUNTIME_ACTAS'
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), private.NoRedirect())
        # One non-mutating IAM permission test; no grant or impersonation.
        private.test_runtime_actas(opener, token)
        token = None
        print('P8_RUNTIME_ACTAS_PASS')
        stage = 'FINAL_PROVENANCE'
        private.verify_private()
        private.verify_cli()
        print('P8_TOOLS_ACTAS_INCOMPLETE=COST_PROTECTED_COMPARISON_BUILD_AUTHORIZATION_RELEASE')
        print('P8_TOOLS_ACTAS_COMPLETE')
        return 0
    except Exception:
        print('P8_TOOLS_ACTAS_STOP|' + stage)
        return 1
    finally:
        token = None
        raw = None


if __name__ == '__main__':
    sys.exit(main())
