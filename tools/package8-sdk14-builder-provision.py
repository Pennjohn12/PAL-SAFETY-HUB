"""UNRUN resource creation proposal. No IAM grants, upload, build or deployment.

The caller must separately authorize this exact one-shot artifact. A local claim
prevents a second invocation; ambiguous cloud outcomes are never retried/adopted.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-builder-provision-081d624')
HELPER = Path('/home/jvpanettiere/.pal-p8-sdk14-global-role-review-9245a68/package8-sdk14-agent-role-review.py')
HELPER_SIZE = 5814
HELPER_SHA = '24bf5ff5942d402eb5156ca9eb20d6cb40480f10bd53363e46553208e38631df'
PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
ACCOUNT = 'jvpanettiere@gmail.com'
BUILDER_ID = 'pal-staging-p8-build'
BUILDER = BUILDER_ID + '@' + PROJECT + '.iam.gserviceaccount.com'
REPO_ID = 'pal-p8-build-artifacts'
REPOSITORY = 'projects/' + PROJECT + '/locations/us-central1/repositories/' + REPO_ID
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
FILE = 'package8-sdk14-builder-provision.py'


def require(ok):
    if not ok:
        raise ValueError('INVALID')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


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
    role = types.ModuleType('pinned_role_definitions')
    exec(compile(raw, str(HELPER), 'exec'), role.__dict__)
    helper, context, transport = role.load_dependencies()
    helper.directory(ROOT)
    require({p.name for p in ROOT.iterdir()} == {FILE})
    transport.ROOT = ROOT
    return helper, context, transport


def claim_once():
    fd = os.open(ROOT / 'attempt.claim', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as out:
        body = b'P8_RESOURCE_CREATION_ATTEMPT_CONSUMED\n'
        require(out.write(body) == len(body))
        out.flush()
        os.fsync(out.fileno())


def command(args, fields=None):
    return [GCLOUD, *args, '--project=' + PROJECT, '--account=' + ACCOUNT,
            '--format=' + ('json(' + fields + ')' if fields else 'json')]


def no_direct_bindings(value):
    require(type(value) is dict and type(value.get('bindings', [])) is list
            and not value.get('bindings', []) and type(value.get('auditConfigs', [])) is list
            and not value.get('auditConfigs', []))


def project_policy(value):
    require(type(value) is dict and type(value.get('etag')) is str and bool(value['etag'])
            and type(value.get('bindings')) is list)
    for binding in value['bindings']:
        require(type(binding) is dict and type(binding.get('role')) is str
                and type(binding.get('members')) is list
                and all(type(x) is str for x in binding['members']))
        require('serviceAccount:' + BUILDER not in binding['members'])
    return canonical(value)


def account_record(value):
    require(type(value) is dict and value.get('email') == BUILDER
            and value.get('projectId') == PROJECT and value.get('disabled', False) is False)
    uid = value.get('uniqueId')
    require(type(uid) is str and re.fullmatch(r'[1-9][0-9]{0,29}', uid))
    require(value.get('name') == 'projects/' + PROJECT + '/serviceAccounts/' + BUILDER)
    return uid


def repository_record(value):
    require(type(value) is dict and value.get('name') == REPOSITORY
            and value.get('format') == 'DOCKER' and value.get('mode') == 'STANDARD_REPOSITORY')
    require(not value.get('kmsKeyName') and not value.get('remoteRepositoryConfig')
            and not value.get('virtualRepositoryConfig') and not value.get('cleanupPolicies'))
    # Default scanning is not disabled or altered. Do not claim scans/API enablement.
    scan = value.get('vulnerabilityScanningConfig', {})
    require(type(scan) is dict and scan.get('enablementConfig', 'ENABLEMENT_CONFIG_UNSPECIFIED')
            in ('ENABLEMENT_CONFIG_UNSPECIFIED', 'INHERITED'))
    return {'name': REPOSITORY, 'format': 'DOCKER', 'mode': 'STANDARD_REPOSITORY',
            'googleManagedEncryptionObserved': True, 'scanningVerified': False}


def main():
    if sys.argv[1:] != ['--create-builder-resources-once']:
        print('P8_BUILDER_STOP|ARGUMENT'); return 1
    phase = 'PROVENANCE'
    attempted = []
    try:
        helper, context, transport = load_dependencies()
        phase = 'ONE_SHOT_CLAIM'
        claim_once()
        def read(args, fields=None):
            return helper.parse(transport.command(command(args, fields), 2097152))
        phase = 'ACCOUNT'
        require(transport.command([GCLOUD, 'auth', 'list', '--filter=status:ACTIVE',
            '--format=value(account)', '--project=' + PROJECT], 256) == (ACCOUNT + '\n').encode())
        phase = 'CONTEXT'
        config = read(['config', 'list'])
        context.require_standard_context(config)
        for section in ('artifacts', 'storage', 'iam'):
            require(type(config.get(section, {})) is dict and not config.get(section, {}))
        phase = 'PROJECT'
        project = read(['projects', 'describe', PROJECT], 'projectId,projectNumber,lifecycleState')
        require(type(project) is dict and project.get('projectId') == PROJECT
                and str(project.get('projectNumber')) == NUMBER and project.get('lifecycleState') == 'ACTIVE')
        phase = 'APIS'
        apis = read(['services', 'list', '--enabled'], 'config.name,state')
        require(type(apis) is list and all(type(x) is dict and type(x.get('config')) is dict
                and type(x['config'].get('name')) is str and x.get('state') == 'ENABLED' for x in apis))
        names = [x['config']['name'] for x in apis]
        require(len(names) == len(set(names)) and {'iam.googleapis.com', 'artifactregistry.googleapis.com'} <= set(names))
        phase = 'ABSENCE'
        require(read(['iam', 'service-accounts', 'list', '--filter=email=' + BUILDER], 'email,projectId') == [])
        require(read(['artifacts', 'repositories', 'list', '--location=us-central1',
                      '--filter=name=' + REPOSITORY], 'name') == [])
        phase = 'PROJECT_POLICY_BEFORE'
        before = project_policy(read(['projects', 'get-iam-policy', PROJECT]))
        print('P8_BUILDER_PREFLIGHT_PASS')
        phase = 'ACCOUNT_CREATE'
        attempted.append('ACCOUNT')
        # The inherited transport is bounded at 30 seconds, no application retry.
        transport.command(command(['iam', 'service-accounts', 'create', BUILDER_ID,
              '--display-name=PAL P8 restricted build worker',
              '--description=Dedicated Package 8 Staging build identity; not runtime'],
             'name,email,projectId,uniqueId,disabled'), 2097152)
        phase = 'ACCOUNT_VERIFY'
        uid = account_record(read(['iam', 'service-accounts', 'describe', BUILDER],
                                 'name,email,projectId,uniqueId,disabled'))
        require(read(['iam', 'service-accounts', 'keys', 'list', '--iam-account=' + BUILDER,
                      '--managed-by=user'], 'name,keyType') == [])
        no_direct_bindings(read(['iam', 'service-accounts', 'get-iam-policy', BUILDER]))
        print('P8_BUILDER_ACCOUNT_CREATED_ZERO_USER_KEYS')
        phase = 'REPOSITORY_CREATE'
        attempted.append('REPOSITORY')
        transport.command(command(['artifacts', 'repositories', 'create', REPO_ID, '--location=us-central1',
              '--repository-format=docker', '--mode=standard-repository',
              '--description=Dedicated Package 8 Staging build artifacts'],
             'name,format,mode,kmsKeyName'), 2097152)
        phase = 'REPOSITORY_VERIFY'
        repo = repository_record(read(['artifacts', 'repositories', 'describe', REPO_ID,
            '--location=us-central1'],
            'name,format,mode,kmsKeyName,remoteRepositoryConfig,virtualRepositoryConfig,cleanupPolicies,vulnerabilityScanningConfig'))
        no_direct_bindings(read(['artifacts', 'repositories', 'get-iam-policy', REPO_ID,
                                '--location=us-central1']))
        phase = 'PROJECT_POLICY_AFTER'
        require(project_policy(read(['projects', 'get-iam-policy', PROJECT])) == before)
        record = {'builder': BUILDER, 'builderUniqueId': uid, 'repository': repo,
                  'userManagedKeys': 0, 'directResourceBindings': 0,
                  'projectPolicyUnchanged': True, 'projectPolicySha256': hashlib.sha256(before).hexdigest(),
                  'effectiveAccessVerified': False, 'buildReady': False, 'deploymentPerformed': False}
        print('P8_BUILDER_RECORD|' + json.dumps(record, sort_keys=True, separators=(',', ':')))
        print('P8_BUILDER_RESOURCES_COMPLETE')
        return 0
    except Exception:
        print('P8_BUILDER_STOP|' + phase)
        print('P8_BUILDER_CREATE_ATTEMPTS|' + str(len(attempted)))
        print('P8_BUILDER_PRESERVE_NO_RETRY')
        return 1


if __name__ == '__main__': sys.exit(main())
