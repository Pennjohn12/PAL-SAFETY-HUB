"""UNRUN: exact upload metadata and caller actAs observation; no cloud writes.

Requires separate one-run/Cloud Shell credential approval. No object contents,
listing, impersonation, source upload, IAM change, build, deployment or cleanup.
The preserved upload module supplies definitions only; its main is never called.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-source-access-0353add')
FILE = 'package8-sdk14-source-access-review.py'
UPLOAD = Path('/home/jvpanettiere/.pal-p8-sdk14-source-upload-a42fda1/package8-sdk14-source-upload.py')
UPLOAD_SIZE = 10432
UPLOAD_SHA = '15060e0a199b2cb077aef73e61d883733f0aaa76a7d3d46a225f8a624e7433ce'
PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
ACCOUNT = 'jvpanettiere@gmail.com'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
BUILDER = 'pal-staging-p8-build@' + PROJECT + '.iam.gserviceaccount.com'
BUILDER_UID = '117185205415881963141'
BUILDER_RESOURCE = 'projects/' + PROJECT + '/serviceAccounts/' + BUILDER
SOURCE = {'bucket': 'gcf-v2-uploads-353920863212.us-central1.cloudfunctions.appspot.com',
          'object': '3717da35-489c-48d3-b54c-3732a3a91608.zip', 'generation': '1792376087399635'}
ZIP_SIZE = 153824
ZIP_SHA = '57492250653291819b2c02d778defb5f25797c8299106e7deae85845f7e8a30c'
ZIP_MD5 = 'NPVi1/S6gddFLOG/Aspqkg=='
CAP = 65536
BUCKET_FIELDS = 'name,projectNumber,location,metageneration,iamConfiguration.uniformBucketLevelAccess.enabled'
OBJECT_FIELDS = 'bucket,name,generation,metageneration,size,md5Hash,contentType'
ACTAS_PATH = '/v1/' + BUILDER_RESOURCE + ':testIamPermissions'
ACTAS_BODY = b'{"permissions":["iam.serviceAccounts.actAs"]}'


def require(ok):
    if not ok:
        raise ValueError('INVALID')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def positive(value):
    return type(value) is str and re.fullmatch(r'[1-9][0-9]{0,19}', value) is not None


def load():
    require(UPLOAD.resolve(strict=True) == UPLOAD)
    parent = UPLOAD.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.getuid()
            and stat.S_IMODE(parent.st_mode) == 0o700)
    fd = os.open(UPLOAD, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and stat.S_IMODE(before.st_mode) == 0o600 and before.st_size == UPLOAD_SIZE)
        raw = os.read(fd, UPLOAD_SIZE + 1); after = os.fstat(fd)
        require(len(raw) == UPLOAD_SIZE and hashlib.sha256(raw).hexdigest() == UPLOAD_SHA
                and all(getattr(before, k) == getattr(after, k) for k in
                        ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')))
    finally:
        os.close(fd)
    upload = types.ModuleType('pinned_upload_definitions')
    exec(compile(raw, str(UPLOAD), 'exec'), upload.__dict__)
    role_raw = upload.read_pinned(upload.ROLE, 5814, upload.ROLE_SHA)
    role = types.ModuleType('pinned_role_definitions')
    exec(compile(role_raw, str(upload.ROLE), 'exec'), role.__dict__)
    helper, context, transport = role.load_dependencies()
    helper.directory(ROOT)
    require({p.name for p in ROOT.iterdir()} == {FILE})
    transport.ROOT = ROOT
    return upload, context, transport


def save(name, value):
    require(name in ('attempt.claim', 'observations.json'))
    raw = canonical(value) + b'\n'
    require(len(raw) <= CAP)
    fd = os.open(ROOT / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        require(stream.write(raw) == len(raw)); stream.flush(); os.fsync(stream.fileno())


def bucket_record(value):
    require(type(value) is dict and value.get('name') == SOURCE['bucket']
            and type(value.get('projectNumber')) is str and value['projectNumber'] == NUMBER
            and value.get('location') == 'US-CENTRAL1' and positive(value.get('metageneration')))
    iam = value.get('iamConfiguration')
    require(type(iam) is dict and type(iam.get('uniformBucketLevelAccess')) is dict)
    enabled = iam['uniformBucketLevelAccess'].get('enabled')
    require(type(enabled) is bool)
    # False is an observation that blocks bucket-conditional IAM, never permission
    # to enable UBLA, alter ACLs, use project-wide access or grant a fallback role.
    return {'bucket': SOURCE['bucket'], 'projectNumber': NUMBER, 'location': 'US-CENTRAL1',
            'metageneration': value['metageneration'], 'uniformBucketAccess': enabled}


def object_record(value):
    require(type(value) is dict and value.get('bucket') == SOURCE['bucket']
            and value.get('name') == SOURCE['object'] and value.get('generation') == SOURCE['generation']
            and positive(value.get('metageneration')) and value.get('size') == str(ZIP_SIZE)
            and value.get('md5Hash') == ZIP_MD5 and value.get('contentType') == 'application/zip')
    # Metadata checksum corroborates the prior pinned PUT; not an independently
    # downloaded SHA-256 or future service-managed copy content attestation.
    return {'storageSource': dict(SOURCE), 'metageneration': value['metageneration'],
            'zipBytes': ZIP_SIZE, 'submittedZipSha256': ZIP_SHA,
            'metadataChecksumMatchesSubmittedZip': True, 'sourceContentsDownloaded': False}


def actas_record(value):
    require(type(value) is dict and set(value) <= {'permissions'})
    permissions = value.get('permissions', [])
    require(type(permissions) is list and permissions in ([], ['iam.serviceAccounts.actAs']))
    return {'caller': ACCOUNT, 'resource': BUILDER_RESOURCE,
            'actAsObserved': bool(permissions), 'permissionChangesAuthorized': False}


def main():
    if sys.argv[1:] != ['--read-only-source-access-once']:
        print('P8_SOURCE_ACCESS_STOP|ARGUMENT'); return 1
    phase = 'PROVENANCE'; cli_attempts = 0; http_attempts = 0
    token = None; token_raw = None
    try:
        upload, context, transport = load()
        phase = 'CLAIM'; save('attempt.claim', {'attemptConsumed': True})
        def command(args, cap=CAP):
            nonlocal cli_attempts
            cli_attempts += 1
            return transport.command(args, cap)
        def read(args, fields=None):
            return upload.parse(command([GCLOUD, *args, '--project=' + PROJECT, '--account=' + ACCOUNT,
                '--format=' + ('json(' + fields + ')' if fields else 'json')]))
        phase = 'ACCOUNT'
        require(command([GCLOUD, 'auth', 'list', '--filter=status:ACTIVE', '--format=value(account)',
                         '--project=' + PROJECT], 256) == (ACCOUNT + '\n').encode())
        phase = 'CONTEXT'
        config = read(['config', 'list']); context.require_standard_context(config)
        for section in ('storage', 'iam', 'functions'):
            require(type(config.get(section, {})) is dict and not config.get(section, {}))
        phase = 'PROJECT'
        project = read(['projects', 'describe', PROJECT], 'projectId,projectNumber,lifecycleState')
        require(type(project) is dict and project.get('projectId') == PROJECT
                and str(project.get('projectNumber')) == NUMBER and project.get('lifecycleState') == 'ACTIVE')
        phase = 'BUILDER'
        builder = read(['iam', 'service-accounts', 'describe', BUILDER], 'name,email,projectId,uniqueId,disabled')
        require(type(builder) is dict and builder.get('name') == BUILDER_RESOURCE
                and builder.get('email') == BUILDER and builder.get('projectId') == PROJECT
                and builder.get('uniqueId') == BUILDER_UID and builder.get('disabled', False) is False)
        print('P8_SOURCE_ACCESS_SESSION_PASS')
        phase = 'BUCKET'
        bucket = bucket_record(read(['storage', 'buckets', 'describe', 'gs://' + SOURCE['bucket'], '--raw'], BUCKET_FIELDS))
        phase = 'OBJECT_METADATA'
        obj = object_record(read(['storage', 'objects', 'describe',
            'gs://' + SOURCE['bucket'] + '/' + SOURCE['object'] + '#' + SOURCE['generation'], '--raw'], OBJECT_FIELDS))
        phase = 'TOKEN'
        token_raw = command([GCLOUD, 'auth', 'print-access-token', '--account=' + ACCOUNT,
                             '--project=' + PROJECT], 16384)
        require(re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,16382}\n', token_raw))
        token = token_raw[:-1].decode('ascii')
        phase = 'CALLER_ACTAS'; http_attempts += 1
        _, body = upload.http_once('iam.googleapis.com', ACTAS_PATH, ACTAS_BODY,
            {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}, 'POST')
        token = None; token_raw = None
        actas = actas_record(upload.parse(body))
        record = {'bucket': bucket, 'object': obj, 'callerAuthority': actas, 'builderUniqueId': BUILDER_UID,
                  'conditionalUploadGrantPrerequisiteObserved': bucket['uniformBucketAccess'],
                  'sourceAccessGranted': False, 'managedCopyVerified': False,
                  'effectiveBuilderAccessVerified': False, 'buildReady': False, 'deploymentPerformed': False}
        phase = 'EVIDENCE'; save('observations.json', record)
        print('P8_SOURCE_ACCESS_RECORD|' + canonical(record).decode('ascii'))
        print('P8_SOURCE_ACCESS_OBSERVATIONS_COMPLETE'); return 0
    except Exception:
        print('P8_SOURCE_ACCESS_STOP|' + phase)
        print('P8_SOURCE_ACCESS_ATTEMPTS|CLI=' + str(cli_attempts) + '|HTTP=' + str(http_attempts))
        print('P8_SOURCE_ACCESS_PRESERVE_NO_RETRY'); return 1
    finally:
        token = None; token_raw = None


if __name__ == '__main__':
    sys.exit(main())
