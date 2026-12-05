"""UNRUN: one exact bucket metadata read after three session checks.

No object list/get, contents, IAM read/write, retry or policy changes.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-source-bucket-569dcc2')
HELPER = Path('/home/jvpanettiere/.pal-p8-sdk14-global-role-review-9245a68/package8-sdk14-agent-role-review.py')
HELPER_SIZE = 5814
HELPER_SHA = '24bf5ff5942d402eb5156ca9eb20d6cb40480f10bd53363e46553208e38631df'
PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
ACCOUNT = 'jvpanettiere@gmail.com'
BUCKET = 'gcf-v2-sources-353920863212-us-central1'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
FIELDS = 'name,projectNumber,location,metageneration,iamConfiguration.uniformBucketLevelAccess.enabled'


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
    require({p.name for p in ROOT.iterdir()} == {'package8-sdk14-source-bucket-review.py'})
    transport.ROOT = ROOT
    return helper, context, transport


def bucket_record(value):
    require(type(value) is dict and value.get('name') == BUCKET)
    require(type(value.get('projectNumber')) is str and value['projectNumber'] == NUMBER)
    require(value.get('location') == 'US-CENTRAL1')
    generation = value.get('metageneration')
    require(type(generation) is str and re.fullmatch(r'[1-9][0-9]{0,19}', generation))
    iam = value.get('iamConfiguration')
    require(type(iam) is dict)
    uniform = iam.get('uniformBucketLevelAccess')
    require(type(uniform) is dict and type(uniform.get('enabled')) is bool)
    return {'bucket': BUCKET, 'projectNumber': NUMBER, 'location': 'US-CENTRAL1',
            'metageneration': generation, 'uniformBucketAccess': uniform['enabled'],
            'conditionalBindingPrerequisiteObserved': uniform['enabled'],
            'sourceContentsVerified': False, 'effectiveAccessVerified': False,
            'futureSourceScopeVerified': False, 'mutationAuthorized': False}


def bucket_query():
    return [GCLOUD, 'storage', 'buckets', 'describe', 'gs://' + BUCKET, '--raw',
            '--project=' + PROJECT, '--account=' + ACCOUNT, '--format=json(' + FIELDS + ')']


def main():
    if sys.argv[1:] != ['--read-only-source-bucket']:
        print('P8_SOURCE_BUCKET_STOP|ARGUMENT'); return 1
    phase = 'PROVENANCE'
    try:
        helper, context, transport = load_dependencies()
        phase = 'ACCOUNT'
        require(transport.command([GCLOUD, 'auth', 'list', '--filter=status:ACTIVE',
            '--format=value(account)', '--project=' + PROJECT], 256) == (ACCOUNT + '\n').encode())
        phase = 'CONTEXT'
        config = helper.parse(transport.command([GCLOUD, 'config', 'list', '--project=' + PROJECT,
            '--account=' + ACCOUNT, '--format=json'], 2097152))
        context.require_standard_context(config)
        # The preserved child environment is minimal. Reject stored Storage overrides
        # too, including custom headers, encryption flags and alternate endpoints.
        require(type(config.get('storage', {})) is dict and not config.get('storage', {}))
        phase = 'PROJECT'
        project = helper.parse(transport.command([GCLOUD, 'projects', 'describe', PROJECT,
            '--project=' + PROJECT, '--account=' + ACCOUNT, '--format=json'], 2097152))
        require(type(project) is dict and project.get('projectId') == PROJECT and
                str(project.get('projectNumber')) == NUMBER and project.get('lifecycleState') == 'ACTIVE')
        print('P8_SOURCE_BUCKET_SESSION_PASS')
        phase = 'BUCKET_COMMAND'
        raw = transport.command(bucket_query(), 2097152)
        phase = 'BUCKET_SCHEMA'
        record = bucket_record(helper.parse(raw))
        print('P8_SOURCE_BUCKET_RECORD|' + json.dumps(record, sort_keys=True, separators=(',', ':')))
        print('P8_SOURCE_BUCKET_OBSERVATIONS_COMPLETE')
        return 0
    except Exception:
        print('P8_SOURCE_BUCKET_STOP|' + phase)
        return 1


if __name__ == '__main__': sys.exit(main())
