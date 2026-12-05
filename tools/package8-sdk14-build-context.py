"""One read-only metadata batch. No build, deployment, token export or release PASS."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
ACCOUNT = 'jvpanettiere@gmail.com'
RUNTIME = 'pal-staging-employee-link@' + PROJECT + '.iam.gserviceaccount.com'
WORKER = NUMBER + '-compute@developer.gserviceaccount.com'
ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-build-context-r01-9e33b34')
HELPER = Path('/home/jvpanettiere/.pal-p8-sdk14-readiness-r03-be866c5/package8-disabled-readback-diagnostic.py')
HELPER_BYTES = 13766
HELPER_SHA = '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
NAMES = ('createEmployeeLinkPendingV1', 'approveEmployeeLinkV1', 'revokeEmployeeLinkV1',
         'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1',
         'getMyLinkedEmployeeCenterV2', 'submitLinkedEmployeeFieldFormV2')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def directory(path):
    info = path.lstat()
    if path.resolve(strict=True) != path or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('directory')


def load_helper():
    directory(ROOT)
    directory(HELPER.parent)
    fd = os.open(HELPER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size != HELPER_BYTES:
            raise ValueError('helper')
        raw = os.read(fd, HELPER_BYTES + 1)
        after = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_size', 'st_uid', 'st_mode', 'st_mtime_ns', 'st_ctime_ns')
        if any(getattr(before, k) != getattr(after, k) for k in fields) or len(raw) != HELPER_BYTES or hashlib.sha256(raw).hexdigest() != HELPER_SHA:
            raise ValueError('helper bytes')
    finally:
        os.close(fd)
    module = types.ModuleType('verified_readback_transport')
    exec(compile(raw, str(HELPER), 'exec'), module.__dict__)
    module.ROOT = ROOT
    return module


def queries():
    """Closed literal list: no source-derived command, prefix selection or fallback."""
    items = [
        ('BUILD_DEFAULT', ['builds', 'get-default-service-account', '--region=us-central1']),
        ('PROJECT_IAM', ['projects', 'get-iam-policy', PROJECT]),
        ('RUNTIME', ['iam', 'service-accounts', 'describe', RUNTIME]),
        ('USER_KEYS', ['iam', 'service-accounts', 'keys', 'list', '--iam-account=' + RUNTIME, '--managed-by=user']),
        ('RUNTIME_IAM', ['iam', 'service-accounts', 'get-iam-policy', RUNTIME]),
        ('FUNCTIONS_INVENTORY', ['functions', 'list', '--regions=us-central1,us-east1']),
    ]
    items += [('P8_FUNCTION_' + str(i + 1), ['functions', 'describe', name, '--gen2', '--region=us-central1']) for i, name in enumerate(NAMES)]
    items += [('RUN_CENTRAL', ['run', 'services', 'list', '--platform=managed', '--region=us-central1']),
              ('RUN_EAST', ['run', 'services', 'list', '--platform=managed', '--region=us-east1'])]
    return [(label, [GCLOUD, *args, '--project=' + PROJECT, '--account=' + ACCOUNT, '--format=json']) for label, args in items]


def obj(value):
    if not isinstance(value, dict):
        raise ValueError('object')
    return value


def array(value):
    if not isinstance(value, list) or len(value) > 256 or any(not isinstance(x, dict) for x in value):
        raise ValueError('array')
    return value


def require_standard_context(value):
    """Inspect configuration only; never load an override credential or change it."""
    obj(value)
    auth = obj(value.get('auth', {}))
    core = obj(value.get('core', {}))
    if any(auth.get(key) not in (None, '') for key in ('impersonate_service_account', 'credential_file_override', 'access_token_file')):
        raise ValueError('credential override')
    if auth.get('disable_credentials') not in (None, '', False, 'false', 'False'):
        raise ValueError('disabled credentials')
    if obj(value.get('api_endpoint_overrides', {})) or obj(value.get('proxy', {})) or core.get('universe_domain') not in (None, '', 'googleapis.com'):
        raise ValueError('endpoint override')


def policy(value):
    obj(value)
    bindings = array(value.get('bindings', []))
    normalized = []
    for b in bindings:
        role = b.get('role')
        members = b.get('members')
        if not isinstance(role, str) or not re.fullmatch(r'(?:roles/[A-Za-z0-9_.]+|projects/pal-safety-hub-staging/roles/[A-Za-z0-9_.]+)', role):
            raise ValueError('role')
        if not isinstance(members, list) or len(members) > 512 or any(not isinstance(x, str) or not x or len(x) > 512 for x in members):
            raise ValueError('members')
        condition = b.get('condition')
        if condition is not None and not isinstance(condition, dict):
            raise ValueError('condition')
        normalized.append({'role': role, 'members': sorted(members), 'condition': condition})
    return sorted(normalized, key=lambda x: json.dumps(x, sort_keys=True))


def roles(bindings, member):
    return sorted([{'role': b['role'], 'condition': b['condition']} for b in bindings if member in b['members']], key=lambda x: json.dumps(x, sort_keys=True))


def function_record(value, name):
    value = obj(value)
    if value.get('name') != f'projects/{PROJECT}/locations/us-central1/functions/{name}':
        raise ValueError('function identity')
    build = obj(value.get('buildConfig', {}))
    service = obj(value.get('serviceConfig', {}))
    env = obj(service.get('environmentVariables', {}))
    labels = obj(value.get('labels', {}))
    state = value.get('state')
    if state not in ('STATE_UNSPECIFIED', 'ACTIVE', 'FAILED', 'DEPLOYING', 'DELETING', 'UNKNOWN'):
        raise ValueError('state')
    # Never emit arbitrary values, environment contents, source URI or state messages.
    update = value.get('updateTime')
    if not isinstance(update, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z', update):
        raise ValueError('update time')
    flags = {
        'state': state,
        'node22': build.get('runtime') == 'nodejs22',
        'codebase': labels.get('firebase-functions-codebase') == 'employee-link-v1',
        'runtimeIdentity': service.get('serviceAccountEmail') == RUNTIME,
        'disabled': env.get('PAL_EMPLOYEE_LINK_ACTIVATION_MODE') == 'disabled',
        'historicalBuildWorker': build.get('serviceAccount') in {f'projects/{p}/serviceAccounts/{WORKER}' for p in (PROJECT, NUMBER)},
        'updateTime': update,
    }
    selected = {k: value.get(k) for k in ('name', 'environment', 'state', 'createTime', 'updateTime', 'buildConfig', 'serviceConfig', 'labels')}
    return selected, flags


def normalize(label, value):
    if label == 'BUILD_DEFAULT':
        value = obj(value)
        if value.get('name') not in {f'projects/{p}/locations/us-central1/defaultServiceAccount' for p in (PROJECT, NUMBER)}:
            raise ValueError('default identity')
        worker = value.get('serviceAccountEmail')
        if not isinstance(worker, str) or not worker:
            raise ValueError('worker')
        return {'name': value['name'], 'serviceAccountEmail': worker}, 1, {'historicalWorker': worker == WORKER}
    if label in ('PROJECT_IAM', 'RUNTIME_IAM'):
        bindings = policy(value)
        flags = {}
        if label == 'PROJECT_IAM':
            worker_roles = roles(bindings, 'serviceAccount:' + WORKER)
            runtime_roles = roles(bindings, 'serviceAccount:' + RUNTIME)
            flags = {'workerUnconditionalEditor': any(b == {'role': 'roles/editor', 'condition': None} for b in worker_roles),
                     'runtimeLoggingOnly': runtime_roles == [{'role': 'roles/logging.logWriter', 'condition': None}]}
        return bindings, len(bindings), flags
    if label == 'RUNTIME':
        value = obj(value)
        if value.get('email') != RUNTIME or value.get('projectId') != PROJECT or not isinstance(value.get('uniqueId'), str) or not value['uniqueId'].isdigit():
            raise ValueError('runtime identity')
        disabled = value.get('disabled', False)
        if type(disabled) is not bool:
            raise ValueError('runtime disabled')
        return {k: value.get(k) for k in ('name', 'projectId', 'uniqueId', 'email', 'disabled')}, 1, {'enabled': not disabled}
    if label == 'USER_KEYS':
        values = array(value)
        for item in values:
            if item.get('keyType') != 'USER_MANAGED' or not isinstance(item.get('name'), str):
                raise ValueError('key')
        return values, len(values), {'zeroUserKeys': len(values) == 0}
    if label.startswith('P8_FUNCTION_'):
        name = NAMES[int(label.rsplit('_', 1)[1]) - 1]
        record, flags = function_record(value, name)
        return record, 1, flags
    if label == 'FUNCTIONS_INVENTORY':
        values = array(value)
        records = []
        for item in values:
            name = item.get('name')
            if not isinstance(name, str) or not re.fullmatch(r'projects/pal-safety-hub-staging/locations/[a-z0-9-]+/functions/[A-Za-z0-9_-]+', name):
                raise ValueError('inventory identity')
            records.append({k: item.get(k) for k in ('name', 'state', 'status', 'environment', 'updateTime', 'buildConfig', 'serviceConfig', 'labels', 'runtime', 'versionId')})
    elif label in ('RUN_CENTRAL', 'RUN_EAST'):
        values = array(value)
        records = []
        for item in values:
            metadata = obj(item.get('metadata'))
            if not isinstance(metadata.get('name'), str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,62}', metadata['name']):
                raise ValueError('Run identity')
            # gcloud run list uses the Knative service representation. No env is printed.
            records.append({'name': metadata['name'], 'uid': metadata.get('uid'), 'generation': metadata.get('generation'),
                            'spec': item.get('spec'), 'status': item.get('status')})
    else:
        raise ValueError('label')
    names = [x['name'] for x in records]
    if len(names) != len(set(names)):
        raise ValueError('duplicate')
    records = sorted(records, key=lambda x: x['name'])
    if label == 'FUNCTIONS_INVENTORY':
        excluded = {f'projects/{PROJECT}/locations/us-central1/functions/{name}' for name in NAMES}
    elif label == 'RUN_CENTRAL':
        excluded = {name.lower() for name in NAMES}
    else:
        excluded = set()
    protected = [x for x in records if x['name'] not in excluded]
    return records, len(records), {'nonP8Count': len(protected), 'nonP8Sha256': digest(protected)}


def main():
    if sys.argv[1:] != ['--read-only-build-context']:
        print('P8_BUILD_CONTEXT_STOP|ARGUMENT')
        return 1
    stage = 'LOCAL_PROVENANCE'
    try:
        helper = load_helper()
        stage = 'ACCOUNT'
        if helper.command([GCLOUD, 'auth', 'list', '--filter=status:ACTIVE', '--format=value(account)', '--project=' + PROJECT], 256) != (ACCOUNT + '\n').encode():
            raise ValueError('account')
        stage = 'CONTEXT'
        require_standard_context(json.loads(helper.command([GCLOUD, 'config', 'list', '--project=' + PROJECT, '--account=' + ACCOUNT, '--format=json'], 2097152)))
        stage = 'PROJECT'
        project = json.loads(helper.command([GCLOUD, 'projects', 'describe', PROJECT, '--project=' + PROJECT, '--account=' + ACCOUNT, '--format=json'], 2097152))
        if obj(project).get('projectId') != PROJECT or str(project.get('projectNumber')) != NUMBER or project.get('lifecycleState') != 'ACTIVE':
            raise ValueError('project')
        print('P8_BUILD_CONTEXT_SESSION_PASS')
        failures = 0
        for label, command in queries():
            phase = 'COMMAND'
            try:
                raw = helper.command(command, 2097152)
                phase = 'SCHEMA'
                selected, count, flags = normalize(label, json.loads(raw))
                print('P8_BUILD_CONTEXT|' + label + '|COUNT=' + str(count) + '|SHA=' + digest(selected) + '|FLAGS=' + json.dumps(flags, sort_keys=True, separators=(',', ':')))
            except Exception:
                failures += 1
                print('P8_BUILD_CONTEXT_FAIL|' + label + '|' + phase)
        print('P8_BUILD_CONTEXT_INCOMPLETE=TOOLS_ACTAS_COST_PROTECTED_COMPARISON_RELEASE')
        print('P8_BUILD_CONTEXT_' + ('COMPLETE' if failures == 0 else 'STOP|PARTIAL'))
        return 0 if failures == 0 else 1
    except Exception:
        print('P8_BUILD_CONTEXT_STOP|' + stage)
        return 1


if __name__ == '__main__':
    sys.exit(main())
