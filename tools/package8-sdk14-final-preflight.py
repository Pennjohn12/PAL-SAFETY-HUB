"""Unexecuted read-only Staging metadata proposal; never build authorization.

Reuses the pinned October 16 projection for genuinely comparable inventories.
No explicit token, API enablement, build, permissions, app data or cleanup.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-restricted-preflight-66ffca2')
PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
ACCOUNT = 'jvpanettiere@gmail.com'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
PINS = {
    'package8-sdk14-build-context.py': (12899, '2570397bf4dfd37d7becb2e7a5401e26fae6c28df5a764dbe5aca9d3ad648216'),
    'package8-disabled-readback-diagnostic.py': (13766, '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9'),
}
BASELINE = {
    'FUNCTIONS_INVENTORY': (22, '55c7592c0728d2f4698b57d14f4f79cb305622915f59525a2d64c59e77f66986'),
    'RUN_CENTRAL': (21, '381f3151abcf2249b5ccdd644e31a56ae1c01e8153ce728a3d8bd03c0f354f92'),
    'RUN_EAST': (2, '79d04eb692dd436d46c23544dc31c2e0610a5e535d170a61c57f820fa3a4dbac'),
}
AGENTS = {
    'FUNCTIONS': ('gcf-admin-robot', 'roles/cloudfunctions.serviceAgent'),
    'RUN': ('serverless-robot-prod', 'roles/run.serviceAgent'),
    'BUILD': ('gcp-sa-cloudbuild', 'roles/cloudbuild.serviceAgent'),
    'ARTIFACT': ('gcp-sa-artifactregistry', 'roles/artifactregistry.serviceAgent'),
    'PUBSUB': ('gcp-sa-pubsub', 'roles/pubsub.serviceAgent'),
    'EVENTARC': ('gcp-sa-eventarc', 'roles/eventarc.serviceAgent'),
}
APIS = ('cloudfunctions.googleapis.com', 'run.googleapis.com', 'cloudbuild.googleapis.com',
        'artifactregistry.googleapis.com', 'eventarc.googleapis.com', 'pubsub.googleapis.com',
        'logging.googleapis.com', 'storage.googleapis.com')
REPOSITORY = f'projects/{PROJECT}/locations/us-central1/repositories/gcf-artifacts'
BUILD_CANDIDATE = f'pal-staging-p8-build@{PROJECT}.iam.gserviceaccount.com'
CANDIDATE_REPOSITORY = f'projects/{PROJECT}/locations/us-central1/repositories/pal-p8-build-artifacts'
BUCKETS = {'SOURCE_BUCKET': f'gcf-v2-sources-{NUMBER}-us-central1',
           'UPLOAD_BUCKET': f'gcf-v2-uploads-{NUMBER}-us-central1.cloudfunctions.appspot.com'}
DEPENDENT_READS = {'BUILD_CANDIDATE_KEYS': 'BUILD_CANDIDATE',
                   'BUILD_CANDIDATE_IAM': 'BUILD_CANDIDATE',
                   'CANDIDATE_REPOSITORY_IAM': 'CANDIDATE_REPOSITORY'}


def require(ok):
    if not ok:
        raise ValueError('INVALID_METADATA')


def agent_email(label):
    return f'service-{NUMBER}@{AGENTS[label][0]}.iam.gserviceaccount.com'


def load_dependencies():
    info = ROOT.lstat()
    require(ROOT.resolve(strict=True) == ROOT and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)
    require({p.name for p in ROOT.iterdir()} == set(PINS) | {'package8-sdk14-final-preflight.py'})
    modules = []
    # Validate both dependencies before executing either local module definition.
    verified = []
    for name, (size, digest) in PINS.items():
        path = ROOT / name
        require(path.resolve(strict=True) == path)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                    and stat.S_IMODE(before.st_mode) == 0o600 and before.st_size == size)
            raw = os.read(fd, size + 1)
            after = os.fstat(fd)
            fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
            require(all(getattr(before, k) == getattr(after, k) for k in fields)
                    and len(raw) == size and hashlib.sha256(raw).hexdigest() == digest)
            verified.append((name, raw))
        finally:
            os.close(fd)
    for name, raw in verified:
        module = types.ModuleType('pinned_' + name.replace('-', '_'))
        exec(compile(raw, name, 'exec'), module.__dict__)
        modules.append(module)
    context, transport = modules
    transport.ROOT = ROOT  # Only the command working directory changes in memory.
    return context, transport


def queries(context):
    extra = [
        ('APIS', ['services', 'list', '--enabled']),
        ('REPOSITORY', ['artifacts', 'repositories', 'describe', 'gcf-artifacts', '--location=us-central1']),
        ('REPOSITORY_IAM', ['artifacts', 'repositories', 'get-iam-policy', 'gcf-artifacts', '--location=us-central1']),
    ]
    extra += [('AGENT_' + label, ['iam', 'service-accounts', 'describe', agent_email(label)]) for label in AGENTS]
    extra += [
        ('BUILD_CANDIDATE', ['iam', 'service-accounts', 'list', '--filter=email=' + BUILD_CANDIDATE]),
        ('CANDIDATE_REPOSITORY', ['artifacts', 'repositories', 'list', '--location=us-central1',
                                '--filter=name=' + CANDIDATE_REPOSITORY]),
    ]
    for label, bucket in BUCKETS.items():
        extra += [(label, ['storage', 'buckets', 'describe', 'gs://' + bucket, '--raw']),
                  (label + '_IAM', ['storage', 'buckets', 'get-iam-policy', 'gs://' + bucket])]
    extra += [
        ('BUILD_CANDIDATE_KEYS', ['iam', 'service-accounts', 'keys', 'list',
                                '--iam-account=' + BUILD_CANDIDATE, '--managed-by=user']),
        ('BUILD_CANDIDATE_IAM', ['iam', 'service-accounts', 'get-iam-policy', BUILD_CANDIDATE]),
        ('CANDIDATE_REPOSITORY_IAM', ['artifacts', 'repositories', 'get-iam-policy',
                                    'pal-p8-build-artifacts', '--location=us-central1']),
    ]
    return context.queries() + [(label, [GCLOUD, *args, '--project=' + PROJECT,
                                        '--account=' + ACCOUNT, '--format=json']) for label, args in extra]


def normalize(context, label, value):
    if label in ('BUILD_CANDIDATE', 'CANDIDATE_REPOSITORY'):
        values = context.array(value)
        require(len(values) <= 1)
        if not values:
            return [], 0, {'present': False}
        item = values[0]
        if label == 'BUILD_CANDIDATE':
            require(item.get('email') == BUILD_CANDIDATE and item.get('projectId') == PROJECT
                    and isinstance(item.get('uniqueId'), str) and item['uniqueId'].isdigit()
                    and type(item.get('disabled', False)) is bool)
            selected = {k: item.get(k) for k in ('name', 'email', 'projectId', 'uniqueId', 'disabled')}
            return [selected], 1, {'present': True, 'enabled': not item.get('disabled', False)}
        require(item.get('name') == CANDIDATE_REPOSITORY and item.get('format') == 'DOCKER')
        require(type(item.get('cleanupPolicyDryRun', False)) is bool)
        cleanup = context.obj(item.get('cleanupPolicies', {}))
        selected = {k: item.get(k) for k in ('name', 'format', 'mode', 'cleanupPolicies',
                    'cleanupPolicyDryRun', 'dockerConfig', 'vulnerabilityScanningConfig', 'kmsKeyName')}
        return [selected], 1, {'present': True, 'cmekConfigured': bool(item.get('kmsKeyName')),
                              'cleanupPoliciesPresent': bool(cleanup)}
    if label in BUCKETS:
        value = context.obj(value)
        require(value.get('name') == BUCKETS[label] and str(value.get('projectNumber')) == NUMBER
                and isinstance(value.get('location'), str) and isinstance(value.get('storageClass'), str))
        iam = context.obj(value.get('iamConfiguration', {}))
        uniform = context.obj(iam.get('uniformBucketLevelAccess', {}))
        require(type(uniform.get('enabled', False)) is bool)
        selected = {k: value.get(k) for k in ('name', 'projectNumber', 'location', 'storageClass',
                    'iamConfiguration', 'encryption', 'retentionPolicy', 'lifecycle', 'versioning')}
        return selected, 1, {'usCentral1': value['location'].lower() == 'us-central1',
                              'uniformBucketAccess': uniform.get('enabled', False)}
    if label in ('BUILD_CANDIDATE_IAM', 'CANDIDATE_REPOSITORY_IAM', 'SOURCE_BUCKET_IAM', 'UPLOAD_BUCKET_IAM'):
        selected = context.policy(value)
        grants = context.roles(selected, 'serviceAccount:' + BUILD_CANDIDATE)
        return selected, len(selected), {'candidateDirectBindingCount': len(grants)}
    if label == 'BUILD_CANDIDATE_KEYS':
        values = context.array(value)
        for item in values:
            require(item.get('keyType') == 'USER_MANAGED' and isinstance(item.get('name'), str))
        selected = [{k: item.get(k) for k in ('name', 'keyType', 'disabled')} for item in values]
        return selected, len(values), {'zeroUserKeys': not values}
    if label == 'APIS':
        values = context.array(value)
        selected = []
        for item in values:
            config = context.obj(item.get('config'))
            name = config.get('name')
            require(isinstance(name, str) and name.endswith('.googleapis.com') and item.get('state') == 'ENABLED')
            selected.append({'name': name, 'state': 'ENABLED'})
        require(len({x['name'] for x in selected}) == len(selected))
        selected.sort(key=lambda x: x['name'])
        return selected, len(selected), {'requiredApisEnabled': set(APIS) <= {x['name'] for x in selected}}
    if label == 'REPOSITORY':
        value = context.obj(value)
        require(value.get('name') == REPOSITORY and value.get('format') == 'DOCKER')
        cleanup = context.obj(value.get('cleanupPolicies', {}))
        require(type(value.get('cleanupPolicyDryRun', False)) is bool)
        selected = {k: value.get(k) for k in ('name', 'format', 'mode', 'cleanupPolicies',
                    'cleanupPolicyDryRun', 'dockerConfig', 'vulnerabilityScanningConfig', 'kmsKeyName')}
        return selected, 1, {'cleanupPoliciesPresent': bool(cleanup),
                              'cleanupDryRun': value.get('cleanupPolicyDryRun', False)}
    if label == 'REPOSITORY_IAM':
        selected = context.policy(value)
        return selected, len(selected), {}
    if label.startswith('AGENT_'):
        value = context.obj(value)
        email = agent_email(label[6:])
        require(value.get('email') == email and value.get('projectId') == PROJECT
                and isinstance(value.get('uniqueId'), str) and value['uniqueId'].isdigit()
                and type(value.get('disabled', False)) is bool)
        selected = {k: value.get(k) for k in ('name', 'email', 'projectId', 'uniqueId', 'disabled')}
        return selected, 1, {'enabled': not value.get('disabled', False)}
    selected, count, flags = context.normalize(label, value)
    flags = dict(flags)
    if label == 'BUILD_DEFAULT':
        # Preserve the original projection/flag; add explicit normalization of
        # the resource-form identity observed in the earlier approved batch.
        flags['existingComputeWorker'] = selected['serviceAccountEmail'] in {
            context.WORKER, *[f'projects/{p}/serviceAccounts/{context.WORKER}' for p in (PROJECT, NUMBER)]}
    if label == 'PROJECT_IAM':
        grants = context.roles(selected, 'serviceAccount:' + BUILD_CANDIDATE)
        flags['candidateDirectProjectBindingCount'] = len(grants)
        flags['candidateProjectLoggingOnly'] = grants == [{'role': 'roles/logging.logWriter', 'condition': None}]
        for key, (_, role) in AGENTS.items():
            flags[key + '_singleExpectedProjectRole'] = context.roles(selected, 'serviceAccount:' + agent_email(key)) == [{'role': role, 'condition': None}]
    if label in BASELINE:
        flags['matchesOctober16ProtectedProjection'] = (flags['nonP8Count'], flags['nonP8Sha256']) == BASELINE[label]
    return selected, count, flags


def main():
    if sys.argv[1:] != ['--read-only-final-preflight']:
        print('P8_FINAL_PREFLIGHT_STOP|ARGUMENT')
        return 1
    stage = 'PROVENANCE'
    try:
        context, transport = load_dependencies()
        stage = 'ACCOUNT'
        require(transport.command([GCLOUD, 'auth', 'list', '--filter=status:ACTIVE', '--format=value(account)',
                                   '--project=' + PROJECT], 256) == (ACCOUNT + '\n').encode())
        stage = 'CONTEXT'
        context.require_standard_context(json.loads(transport.command([GCLOUD, 'config', 'list',
            '--project=' + PROJECT, '--account=' + ACCOUNT, '--format=json'], 2097152)))
        stage = 'PROJECT'
        project = context.obj(json.loads(transport.command([GCLOUD, 'projects', 'describe', PROJECT,
            '--project=' + PROJECT, '--account=' + ACCOUNT, '--format=json'], 2097152)))
        require(project.get('projectId') == PROJECT and str(project.get('projectNumber')) == NUMBER
                and project.get('lifecycleState') == 'ACTIVE')
        print('P8_FINAL_PREFLIGHT_SESSION_PASS')
        print('P8_PROTECTED_PROJECTION_SHA=' + PINS['package8-sdk14-build-context.py'][1])
        print('P8_PROTECTED_BASELINE=2026-10-16_LIMITED_METADATA_NOT_FULL_RELEASE_BASELINE')
        failures = 0
        existence = {}
        for label, args in queries(context):
            prerequisite = DEPENDENT_READS.get(label)
            if prerequisite and existence.get(prerequisite) is not True:
                # Absence requires a successfully parsed exact-filter list.
                # Query/schema failure is UNKNOWN, never converted to absence.
                state = 'ABSENT' if existence.get(prerequisite) is False else 'UNKNOWN'
                print('P8_FINAL_PREFLIGHT_SKIP|' + label + '|' + state)
                continue
            phase = 'COMMAND'
            try:
                raw = transport.command(args, 2097152)
                phase = 'SCHEMA'
                selected, count, flags = normalize(context, label, json.loads(raw))
                if label in ('BUILD_CANDIDATE', 'CANDIDATE_REPOSITORY'):
                    existence[label] = flags['present']
                print('P8_FINAL_METADATA|' + label + '|COUNT=' + str(count) + '|SHA=' + context.digest(selected)
                      + '|FLAGS=' + json.dumps(flags, sort_keys=True, separators=(',', ':')))
            except Exception:
                failures += 1
                print('P8_FINAL_PREFLIGHT_FAIL|' + label + '|' + phase)
        print('P8_FINAL_PREFLIGHT_INCOMPLETE=PROVISIONING_APPROVAL_EFFECTIVE_AUTHORITY_SOURCE_OBJECT_SCOPE_REPOSITORY_ENCRYPTION_PROTECTED_DETAIL_AND_HISTORY_SOURCE_BUILD_LINKAGE_TRANSPORT_RELEASE')
        print('P8_FINAL_PREFLIGHT_' + ('OBSERVATIONS_COMPLETE' if failures == 0 else 'STOP|PARTIAL'))
        return 0 if failures == 0 else 1
    except Exception:
        print('P8_FINAL_PREFLIGHT_STOP|' + stage)
        return 1


if __name__ == '__main__':
    sys.exit(main())
