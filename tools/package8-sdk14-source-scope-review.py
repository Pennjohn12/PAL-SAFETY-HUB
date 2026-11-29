"""UNRUN read-only proposal: seven source references + one encryption policy.

No source contents/listing, upload URL/token, IAM change, build or retry.
Existing source references are historical evidence, not future upload grants.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-source-scope-7770228')
HELPER = Path('/home/jvpanettiere/.pal-p8-sdk14-global-role-review-9245a68/package8-sdk14-agent-role-review.py')
HELPER_SIZE = 5814
HELPER_SHA = '24bf5ff5942d402eb5156ca9eb20d6cb40480f10bd53363e46553208e38631df'
PROJECT = 'pal-safety-hub-staging'
ACCOUNT = 'jvpanettiere@gmail.com'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
CONSTRAINT = 'gcp.restrictNonCmekServices'
NAMES = ('createEmployeeLinkPendingV1', 'approveEmployeeLinkV1', 'revokeEmployeeLinkV1',
         'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1',
         'getMyLinkedEmployeeCenterV2', 'submitLinkedEmployeeFieldFormV2')
FIELDS = 'name,state,kmsKeyName,' + ','.join(
    'buildConfig.' + branch + '.' + field
    for branch in ('source.storageSource', 'sourceProvenance.resolvedStorageSource')
    for field in ('bucket', 'object', 'generation'))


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
    role = types.ModuleType('pinned_role_reader')
    exec(compile(raw, str(HELPER), 'exec'), role.__dict__)
    helper, context, transport = role.load_dependencies()
    helper.directory(ROOT)
    require({p.name for p in ROOT.iterdir()} == {'package8-sdk14-source-scope-review.py'})
    transport.ROOT = ROOT
    return helper, context, transport


def obj(value):
    require(type(value) is dict)
    return value


def source(value):
    obj(value)
    if not value:
        return {'status': 'ABSENT'}
    require(set(value) <= {'bucket', 'object', 'generation'})
    bucket, name, generation = value.get('bucket'), value.get('object'), value.get('generation')
    require(type(bucket) is str and re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,220}[a-z0-9]', bucket))
    require(type(name) is str and 1 <= len(name) <= 1024 and
            re.fullmatch(r'[A-Za-z0-9_./-]+', name) and
            all(part not in ('', '.', '..') for part in name.split('/')))
    require(generation is None or (type(generation) is str and re.fullmatch(r'0|[1-9][0-9]{0,19}', generation)))
    return {'status': 'OBSERVED', 'bucket': bucket, 'object': name,
            'generation': generation, 'generationResolved': generation not in (None, '0')}


def function_record(value, name):
    obj(value)
    require(value.get('name') == f'projects/{PROJECT}/locations/us-central1/functions/{name}'
            and value.get('state') == 'FAILED')
    build = obj(value.get('buildConfig', {}))
    declared = obj(build.get('source', {}))
    provenance = obj(build.get('sourceProvenance', {}))
    key = value.get('kmsKeyName')
    require(key is None or type(key) is str)
    return {'function': name, 'declared': source(declared.get('storageSource', {})),
            'resolved': source(provenance.get('resolvedStorageSource', {})),
            'functionCmekConfigured': bool(key),
            'futureSourceScopeVerified': False}


def encryption_record(value):
    obj(value)
    require(value.get('constraint') == 'constraints/' + CONSTRAINT)
    require('booleanPolicy' not in value and 'restoreDefault' not in value)
    policy = obj(value.get('listPolicy', {}))
    require(set(policy) <= {'allowedValues', 'deniedValues', 'allValues', 'suggestedValue', 'inheritFromParent'})
    result = {}
    for field in ('allowedValues', 'deniedValues'):
        entries = policy.get(field, [])
        require(type(entries) is list and len(entries) <= 128 and
                all(type(v) is str and re.fullmatch(r'[a-z][a-z0-9.-]{0,100}\.googleapis\.com', v) for v in entries)
                and len(set(entries)) == len(entries))
        result[field] = sorted(entries)
    all_values = policy.get('allValues', 'ALL_VALUES_UNSPECIFIED')
    require(all_values in ('ALLOW', 'DENY', 'ALL_VALUES_UNSPECIFIED'))
    require(not (result['allowedValues'] and result['deniedValues']))
    require(all_values == 'ALL_VALUES_UNSPECIFIED' or not (result['allowedValues'] or result['deniedValues']))
    require(type(policy.get('inheritFromParent', False)) is bool and not policy.get('inheritFromParent', False))
    return {'constraint': CONSTRAINT, **result, 'allValues': all_values,
            'interpretationRequired': True, 'repositoryCompatibilityVerified': False}


def queries():
    common = ['--project=' + PROJECT, '--account=' + ACCOUNT]
    return [(name, [GCLOUD, 'functions', 'describe', name, '--gen2', '--region=us-central1',
                    *common, '--format=json(' + FIELDS + ')']) for name in NAMES] + [
        ('CMEK_POLICY', [GCLOUD, 'resource-manager', 'org-policies', 'describe', CONSTRAINT,
                         '--effective', *common, '--format=json'])]


def main():
    if sys.argv[1:] != ['--read-only-source-scope']:
        print('P8_SOURCE_SCOPE_STOP|ARGUMENT'); return 1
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
        require(type(project) is dict and project.get('projectId') == PROJECT and
                str(project.get('projectNumber')) == '353920863212' and project.get('lifecycleState') == 'ACTIVE')
        print('P8_SOURCE_SCOPE_SESSION_PASS')
        for index, (name, args) in enumerate(queries(), 1):
            label = 'FUNCTION_' + str(index) if index <= 7 else 'CMEK_POLICY'
            phase = label + '_COMMAND'
            raw = transport.command(args, 2097152)
            phase = label + '_SCHEMA'
            value = helper.parse(raw)
            record = function_record(value, name) if index <= 7 else encryption_record(value)
            print('P8_SOURCE_SCOPE_RECORD|' + json.dumps(record, sort_keys=True, separators=(',', ':')))
        print('P8_SOURCE_SCOPE_OBSERVATIONS_COMPLETE')
        return 0
    except Exception:
        print('P8_SOURCE_SCOPE_STOP|' + phase)
        return 1


if __name__ == '__main__': sys.exit(main())
