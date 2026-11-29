"""UNRUN: two exact predefined-role definitions, not another resource inventory.

Five CLI calls maximum including session checks. No grants, token export,
deployment, application data, file writes, cleanup or automatic retry.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-global-role-review-9245a68')
HELPER = Path('/home/jvpanettiere/.pal-p8-sdk14-access-gap-40291c9/package8-sdk14-access-gap.py')
HELPER_SIZE = 8804
HELPER_SHA = 'a439e9836e813728504039425aaa2567127e03dd1a7ff3d79052f65c463ca7ea'
PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
ACCOUNT = 'jvpanettiere@gmail.com'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
ROLES = ('roles/cloudfunctions.standardServiceAgent', 'roles/cloudfunctions.serviceAgent')
# Presence observations, not an exhaustive effective-permission authorization.
CHECKS = ('cloudbuild.builds.create', 'cloudbuild.builds.get', 'iam.serviceAccounts.actAs',
          'iam.serviceAccounts.getAccessToken', 'artifactregistry.repositories.downloadArtifacts',
          'artifactregistry.repositories.uploadArtifacts', 'run.services.create',
          'run.services.update', 'storage.objects.get')


def require(ok):
    if not ok:
        raise ValueError('INVALID')


def load_dependencies():
    require(HELPER.resolve(strict=True) == HELPER)
    fd = os.open(HELPER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and stat.S_IMODE(before.st_mode) == 0o600 and before.st_size == HELPER_SIZE)
        raw = os.read(fd, HELPER_SIZE + 1)
        after = os.fstat(fd)
        require(all(getattr(before, k) == getattr(after, k) for k in
                    ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))
                and len(raw) == HELPER_SIZE and hashlib.sha256(raw).hexdigest() == HELPER_SHA)
    finally:
        os.close(fd)
    helper = types.ModuleType('pinned_access_gap')
    exec(compile(raw, str(HELPER), 'exec'), helper.__dict__)
    helper.directory(ROOT)
    require({p.name for p in ROOT.iterdir()} == {'package8-sdk14-agent-role-review.py'})
    _, context, transport = helper.load_dependencies()
    transport.ROOT = ROOT
    return helper, context, transport


def role_summary(value, expected):
    require(type(value) is dict and value.get('name') == expected)
    stage = value.get('stage')
    require(stage in ('ALPHA', 'BETA', 'GA', 'DEPRECATED', 'DISABLED', 'EAP'))
    deleted = value.get('deleted', False)
    require(type(deleted) is bool)
    permissions = value.get('includedPermissions')
    require(type(permissions) is list and 0 < len(permissions) <= 4096)
    require(all(type(p) is str and len(p) <= 160 and re.fullmatch(r'[A-Za-z0-9]+(?:\.[A-Za-z0-9_]+){2,}', p)
                for p in permissions))
    require(len(set(permissions)) == len(permissions))
    canonical = json.dumps(sorted(permissions), separators=(',', ':')).encode()
    summary = {'role': expected, 'stage': stage, 'deleted': deleted,
               'permissionCount': len(permissions), 'permissionsSha256': hashlib.sha256(canonical).hexdigest(),
               'checks': {p: p in permissions for p in CHECKS},
               'effectiveAuthorityVerified': False, 'releaseReady': False}
    return summary, set(permissions)


def queries():
    # Predefined roles are global. --project here selects a custom-role parent;
    # keep Staging quota attribution separate from the role resource scope.
    return [[GCLOUD, 'iam', 'roles', 'describe', role, '--billing-project=' + PROJECT,
             '--account=' + ACCOUNT, '--format=json'] for role in ROLES]


def main():
    if sys.argv[1:] != ['--read-only-agent-roles']:
        print('P8_AGENT_ROLES_STOP|ARGUMENT')
        return 1
    phase = 'PROVENANCE'
    try:
        helper, context, transport = load_dependencies()
        phase = 'ACCOUNT'
        require(transport.command([GCLOUD, 'auth', 'list', '--filter=status:ACTIVE',
            '--format=value(account)', '--project=' + PROJECT], 256) == (ACCOUNT + '\n').encode())
        phase = 'CONTEXT'
        context.require_standard_context(helper.parse(transport.command([GCLOUD, 'config', 'list',
            '--project=' + PROJECT, '--account=' + ACCOUNT, '--format=json'], 2097152)))
        phase = 'PROJECT'
        project = helper.parse(transport.command([GCLOUD, 'projects', 'describe', PROJECT,
            '--project=' + PROJECT, '--account=' + ACCOUNT, '--format=json'], 2097152))
        require(type(project) is dict and project.get('projectId') == PROJECT
                and str(project.get('projectNumber')) == NUMBER and project.get('lifecycleState') == 'ACTIVE')
        print('P8_AGENT_ROLES_SESSION_PASS')
        observed = []
        for i, args in enumerate(queries()):
            phase = 'ROLE_' + str(i + 1) + '_COMMAND'
            raw = transport.command(args, 2097152)
            phase = 'ROLE_' + str(i + 1) + '_SCHEMA'
            record, permissions = role_summary(helper.parse(raw), ROLES[i])
            observed.append(permissions)
            print('P8_AGENT_ROLES_RECORD|' + json.dumps(record, sort_keys=True, separators=(',', ':')))
        print('P8_AGENT_ROLES_COMPARISON|' + json.dumps({
            'standardOnlyCount': len(observed[0] - observed[1]),
            'historicalOnlyCount': len(observed[1] - observed[0]),
            'samePermissions': observed[0] == observed[1]}, sort_keys=True, separators=(',', ':')))
        print('P8_AGENT_ROLES_OBSERVATIONS_COMPLETE')
        return 0
    except Exception:
        print('P8_AGENT_ROLES_STOP|' + phase)
        return 1


if __name__ == '__main__':
    sys.exit(main())
