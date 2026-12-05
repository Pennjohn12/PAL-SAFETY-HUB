"""UNRUN: two conditional bucket bindings, separately approval-gated.

No source contents, upload, build, deploy, caller/base grant, cleanup or retry.
Existing signed-in user token stays in memory. A partial/ambiguous write stops.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-source-read-88df789')
FILE = 'package8-sdk14-source-read-grants.py'
REVIEW = Path('/home/jvpanettiere/.pal-p8-sdk14-source-access-0353add/package8-sdk14-source-access-review.py')
REVIEW_SIZE = 9741
REVIEW_SHA = '636a86c2b7838717f7f3e427a9f3a1604f3367fc2b05fec3f25e66457458bdf1'
BASE = Path('/home/jvpanettiere/.pal-p8-sdk14-builder-base-access-af32143/package8-sdk14-builder-base-access.py')
BASE_SIZE = 12705
BASE_SHA = 'f200c27e4d0de1d0f07b9b4fea6cfd568345af805f2b9aa11dc959d032b040eb'
PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
ACCOUNT = 'jvpanettiere@gmail.com'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
BUILDER = 'pal-staging-p8-build@' + PROJECT + '.iam.gserviceaccount.com'
UID = '117185205415881963141'
MEMBER = 'serviceAccount:' + BUILDER
ROLE = 'roles/storage.objectViewer'
TARGETS = {
    'upload': ('gcf-v2-uploads-353920863212.us-central1.cloudfunctions.appspot.com',
               ('3717da35-489c-48d3-b54c-3732a3a91608.zip',)),
    'managed': ('gcf-v2-sources-353920863212-us-central1', (
        'createEmployeeLinkPendingV1/function-source.zip',
        'approveEmployeeLinkV1/function-source.zip',
        'revokeEmployeeLinkV1/function-source.zip',
        'relinkEmployeeIdentityV1/function-source.zip',
        'resumeMyEmployeeLinkOperationV1/function-source.zip',
        'getMyLinkedEmployeeCenterV2/function-source.zip',
        'submitLinkedEmployeeFieldFormV2/function-source.zip')),
}
CAP = 65536


def require(ok):
    if not ok: raise ValueError('INVALID')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def directory(path):
    s = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISDIR(s.st_mode)
            and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700)


def load():
    # Bootstrap one previously reviewed definition module. No consumed main runs.
    directory(REVIEW.parent)
    require(REVIEW.resolve(strict=True) == REVIEW)
    fd = os.open(REVIEW, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
                and stat.S_IMODE(s.st_mode) == 0o600 and s.st_size == REVIEW_SIZE)
        raw = os.read(fd, REVIEW_SIZE + 1); t = os.fstat(fd)
        require(len(raw) == REVIEW_SIZE and hashlib.sha256(raw).hexdigest() == REVIEW_SHA
                and all(getattr(s, k) == getattr(t, k) for k in
                    ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')))
    finally:
        os.close(fd)
    review = types.ModuleType('pinned_metadata_definitions')
    exec(compile(raw, str(REVIEW), 'exec'), review.__dict__)
    review.ROOT = ROOT; review.FILE = FILE
    upload, context, transport = review.load()
    directory(BASE.parent)
    raw = upload.read_pinned(BASE, BASE_SIZE, BASE_SHA)
    base = types.ModuleType('pinned_policy_definitions')
    exec(compile(raw, str(BASE), 'exec'), base.__dict__)
    return review, upload, base, context, transport


def binding(target):
    require(target in TARGETS)
    bucket, names = TARGETS[target]
    expressions = ['resource.name == ' + json.dumps('projects/_/buckets/' + bucket + '/objects/' + n)
                   for n in names]
    return {'role': ROLE, 'members': [MEMBER], 'condition': {
        'title': 'pal_p8_sdk14_' + target + '_exact_sources',
        'description': 'Exact source names only; versions are not restricted by IAM.',
        'expression': 'resource.type == "storage.googleapis.com/Object" && (' + ' || '.join(expressions) + ')'}}


def storage_policy(value, target, base):
    require(target in TARGETS and type(value) is dict
            and {'kind', 'resourceId', 'etag', 'bindings'} <= set(value)
            and set(value) <= {'kind', 'resourceId', 'version', 'etag', 'bindings', 'auditConfigs'}
            and value['kind'] == 'storage#policy'
            and value['resourceId'] == 'projects/_/buckets/' + TARGETS[target][0])
    base.policy({k: v for k, v in value.items() if k not in ('kind', 'resourceId')})
    require(len(canonical(value)) <= CAP)
    return copy.deepcopy(value)


def propose(value, target, base):
    result = storage_policy(value, target, base)
    new = binding(target)
    # Unexpected preexisting builder authority is drift, not an idempotent retry.
    require(not any(MEMBER in b['members'] or b.get('condition', {}).get('title') == new['condition']['title']
                    for b in result['bindings']))
    result['version'] = 3
    result['bindings'].append(new)
    return storage_policy(result, target, base)


def same_policy(value, expected, target, base):
    observed = storage_policy(value, target, base)
    expected = storage_policy(expected, target, base)
    def core(p): return {k: v for k, v in p.items() if k not in ('kind', 'resourceId')}
    require(base.comparable(core(observed)) == base.comparable(core(expected)))
    return observed


def bucket_record(value, target):
    require(type(value) is dict and value.get('name') == TARGETS[target][0]
            and value.get('projectNumber') == NUMBER and value.get('location') == 'US-CENTRAL1'
            and type(value.get('metageneration')) is str
            and re.fullmatch(r'[1-9][0-9]{0,19}', value['metageneration']))
    iam = value.get('iamConfiguration')
    require(type(iam) is dict and type(iam.get('uniformBucketLevelAccess')) is dict
            and iam['uniformBucketLevelAccess'].get('enabled') is True)
    return {'bucket': TARGETS[target][0], 'metageneration': value['metageneration'], 'uniformBucketAccess': True}


def builder_record(value):
    require(type(value) is dict and value.get('name') == 'projects/' + PROJECT + '/serviceAccounts/' + BUILDER
            and value.get('projectId') == PROJECT and value.get('email') == BUILDER
            and value.get('uniqueId') == UID and value.get('disabled', False) is False)


def save(name, value):
    allowed = {'attempt.claim', 'receipt.json'} | {
        t + '-' + stage + '.json' for t in TARGETS for stage in ('before', 'proposed', 'response', 'after')}
    require(name in allowed); directory(ROOT)
    raw = canonical(value) + b'\n'; require(len(raw) <= CAP)
    fd = os.open(ROOT / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        require(stream.write(raw) == len(raw)); stream.flush(); os.fsync(stream.fileno())


def main():
    if sys.argv[1:] != ['--grant-exact-source-read-once']:
        print('P8_SOURCE_READ_STOP|ARGUMENT'); return 1
    phase = 'PROVENANCE'; cli = 0; http = 0; sets = 0; token = None; token_raw = None
    try:
        review, upload, base, context, transport = load()
        phase = 'CLAIM'; save('attempt.claim', {'attemptConsumed': True})
        def command(args, cap=CAP):
            nonlocal cli
            cli += 1
            return transport.command(args, cap)
        def read(args, fields=None):
            return upload.parse(command([GCLOUD, *args, '--project=' + PROJECT, '--account=' + ACCOUNT,
                '--format=' + ('json(' + fields + ')' if fields else 'json')]))
        def api(target, method='GET', body=None):
            nonlocal http, sets
            require(target in TARGETS and method in ('GET', 'PUT'))
            path = '/storage/v1/b/' + TARGETS[target][0] + '/iam'
            if method == 'GET':
                require(body is None); path += '?optionsRequestedPolicyVersion=3'
            else:
                require(type(body) is bytes and len(body) <= CAP)
                sets += 1
            http += 1
            _, response = upload.http_once('storage.googleapis.com', path, body,
                {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}, method)
            return upload.parse(response)
        phase = 'ACCOUNT'
        require(command([GCLOUD, 'auth', 'list', '--filter=status:ACTIVE', '--format=value(account)',
                         '--project=' + PROJECT], 256) == (ACCOUNT + '\n').encode())
        phase = 'CONTEXT'
        config = read(['config', 'list']); context.require_standard_context(config)
        for section in ('storage', 'iam', 'functions'):
            require(type(config.get(section, {})) is dict and not config.get(section, {}))
        phase = 'PROJECT'
        p = read(['projects', 'describe', PROJECT], 'projectId,projectNumber,lifecycleState')
        require(type(p) is dict and p.get('projectId') == PROJECT
                and str(p.get('projectNumber')) == NUMBER and p.get('lifecycleState') == 'ACTIVE')
        phase = 'BUILDER'
        sa_query = ['iam', 'service-accounts', 'describe', BUILDER]
        sa_fields = 'name,email,projectId,uniqueId,disabled'
        keys_query = ['iam', 'service-accounts', 'keys', 'list', '--iam-account=' + BUILDER, '--managed-by=user']
        builder_record(read(sa_query, sa_fields)); require(read(keys_query, 'name,keyType') == [])
        buckets = {}
        for target in TARGETS:
            phase = 'BUCKET_' + target.upper()
            buckets[target] = bucket_record(read(['storage', 'buckets', 'describe',
                'gs://' + TARGETS[target][0], '--raw'], review.BUCKET_FIELDS), target)
        phase = 'OBJECT_METADATA'
        obj = review.object_record(read(['storage', 'objects', 'describe',
            'gs://' + review.SOURCE['bucket'] + '/' + review.SOURCE['object'] + '#' + review.SOURCE['generation'],
            '--raw'], review.OBJECT_FIELDS))
        phase = 'TOKEN'
        token_raw = command([GCLOUD, 'auth', 'print-access-token', '--account=' + ACCOUNT,
                             '--project=' + PROJECT], 16384)
        require(re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,16382}\n', token_raw))
        token = token_raw[:-1].decode('ascii')
        proposed = {}; after = {}
        for target in TARGETS:
            phase = 'POLICY_' + target.upper()
            before = storage_policy(api(target), target, base)
            proposed[target] = propose(before, target, base)
            save(target + '-before.json', before); save(target + '-proposed.json', proposed[target])
        print('P8_SOURCE_READ_PREFLIGHT_PASS')
        for target in TARGETS:
            phase = 'FILE_' + target.upper()
            raw = canonical(proposed[target]) + b'\n'
            upload.read_pinned(ROOT / (target + '-proposed.json'), len(raw), hashlib.sha256(raw).hexdigest())
            phase = 'SET_' + target.upper()
            response = api(target, 'PUT', canonical(proposed[target]))
            save(target + '-response.json', response)
            same_policy(response, proposed[target], target, base)
            phase = 'READBACK_' + target.upper()
            after[target] = same_policy(api(target), proposed[target], target, base)
            save(target + '-after.json', after[target])
            print('P8_SOURCE_READ_' + target.upper() + '_VERIFIED')
        phase = 'FINAL_PRESERVATION'
        # Recheck first policy after second write; second was just read back.
        same_policy(api('upload'), after['upload'], 'upload', base)
        builder_record(read(sa_query, sa_fields)); require(read(keys_query, 'name,keyType') == [])
        token = None; token_raw = None
        record = {'builderUniqueId': UID, 'addedBindings': [
            {'bucket': TARGETS[t][0], 'binding': binding(t)} for t in TARGETS],
            'policySha256': {t: hashlib.sha256(canonical(after[t])).hexdigest() for t in TARGETS},
            'buckets': buckets, 'source': obj, 'zeroUserManagedKeys': True,
            'nameScopeIncludesVersions': True, 'callerGrantAdded': False,
            'effectiveBuilderAccessVerified': False, 'managedCopyVerified': False,
            'buildReady': False, 'deploymentPerformed': False}
        phase = 'EVIDENCE'; save('receipt.json', record)
        print('P8_SOURCE_READ_RECORD|' + canonical(record).decode('ascii'))
        print('P8_SOURCE_READ_COMPLETE'); return 0
    except Exception:
        print('P8_SOURCE_READ_STOP|' + phase)
        print('P8_SOURCE_READ_ATTEMPTS|CLI=' + str(cli) + '|HTTP=' + str(http) + '|PUT=' + str(sets))
        print('P8_SOURCE_READ_PRESERVE_NO_RETRY'); return 1
    finally:
        token = None; token_raw = None


if __name__ == '__main__': sys.exit(main())
