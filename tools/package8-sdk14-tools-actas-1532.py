"""New 15.32.0 candidate: separately approved tool-provenance/ActAs check. Never a release gate.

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

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-tools-actas-r02-0504606')
HISTORICAL_ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-tools-actas-r01-07bbb01')
CONTEXT_ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-build-context-r01-9e33b34')
TRANSPORT_ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-readiness-r03-be866c5')
PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
ACCOUNT = 'jvpanettiere@gmail.com'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
CLI_FILES = {
    "lib/bin/firebase.js": {
        "size": 902,
        "sha256": "1e05ff8373e5a5c7222475a0d90d4db58c85c2f281d44d4884bc96062288b864"
    },
    "lib/deploy/functions/backend.js": {
        "size": 15094,
        "sha256": "1ee0f8d1769933e3d638d3beaabe8088df807d4793273fc4305c528284982299"
    },
    "lib/deploy/functions/checkIam.js": {
        "size": 9858,
        "sha256": "40f25fcf498ec4f05051e5d753d68dc73f8cd585dd31123bee61d9e422e39690"
    },
    "lib/deploy/functions/prepare.js": {
        "size": 34531,
        "sha256": "bdfd372e737ab84b9ce4242ad9ea69652400bef9080400cbb096005217df5d04"
    },
    "lib/deploy/functions/prepareFunctionsUpload.js": {
        "size": 5848,
        "sha256": "db73eefa9de70e77a0f8bb0f602e87e6a97c067fd8362f8931a54230803e07cb"
    },
    "lib/deploy/functions/release/fabricator.js": {
        "size": 42629,
        "sha256": "268fdf252305654d1606b9fe674344d4e5281c5927ad9eef53336e6f547f9364"
    },
    "lib/deploy/functions/runtimes/node/index.js": {
        "size": 10491,
        "sha256": "adc89488bb4c87808e90a54b94606c31873c010c24f76ca2b867bf2bfe8ccfa1"
    },
    "lib/functions/env.js": {
        "size": 11665,
        "sha256": "1965c544fa1836e24f1409dac5456152011a2d2a33dffbb8061264a3e00719d2"
    },
    "lib/functions/projectConfig.js": {
        "size": 10100,
        "sha256": "12d5ec943caf868c12af12e6ed6a2ec941c0fb21468ab8a864602fe761e074d7"
    },
    "lib/gcp/cloudfunctionsv2.js": {
        "size": 21376,
        "sha256": "c9fd8ed8e6faf0cad70051cdec048a7a222760384a14b45f5f01d38418d22752"
    },
    "package.json": {
        "size": 4176,
        "sha256": "3320b91da8774da36a660712d93cb84213abddf680cf35f7fdcdb58531030a69"
    },
    "lib/deploy/functions/release/executor.js": {
        "size": 3485,
        "sha256": "6adc8e72dec8d7512bab419762b2dba157b4327c37a7a3f59f6e439aa5338eb3"
    },
    "lib/deploy/functions/release/sourceTokenScraper.js": {
        "size": 2951,
        "sha256": "100294eaf875b97eb44932911d94a64a9efd5fe7d98f22c1a778935a0651d7c2"
    },
    "lib/deploy/functions/ensure.js": {
        "size": 7436,
        "sha256": "76be3cd2354a690ed2e201394aed8f7bf439c106e12740511ae7204f084c9f56"
    },
    "lib/deploy/functions/functionsDeployHelper.js": {
        "size": 6981,
        "sha256": "bab283f3bc970573bfb787e594fe79f73a37d4f8e8452e7bcb43130bb4e5cc84"
    }
}
PINS = {
    'private': (HISTORICAL_ROOT / 'package8-private-readiness.py', 14667, '8bbb55f325b61d540d0d7466ae2ff233ae2cb9452dab6b862f2fd38120f3fff8'),
    'context': (CONTEXT_ROOT / 'package8-sdk14-build-context.py', 12899, '2570397bf4dfd37d7becb2e7a5401e26fae6c28df5a764dbe5aca9d3ad648216'),
    'transport': (TRANSPORT_ROOT / 'package8-disabled-readback-diagnostic.py', 13766, '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9'),
}


def directory(path):
    info = path.lstat()
    if path.resolve(strict=True) != path or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('directory')


def load_helpers():
    directory(ROOT)
    if {p.name for p in ROOT.iterdir()} != {'package8-sdk14-tools-actas-1532.py'}:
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
    modules['private'].CLI_FILES = CLI_FILES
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
        for name, expected in [('node', b'v22.23.2\n'), ('firebase', b'15.32.0\n'), ('pnpm', b'11.19.0\n')]:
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
