"""UNRUN: one exact Function metadata GET, no build/update, logs or retry."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-first-update-46bea39')
PROJECT = 'pal-safety-hub-staging'
ACCOUNT = 'jvpanettiere@gmail.com'
FIRST = 'createEmployeeLinkPendingV1'
FUNCTION = f'projects/{PROJECT}/locations/us-central1/functions/{FIRST}'
RUNTIME = f'pal-staging-employee-link@{PROJECT}.iam.gserviceaccount.com'
BUILDER = f'projects/{PROJECT}/serviceAccounts/pal-staging-p8-build@{PROJECT}.iam.gserviceaccount.com'
PINS = {
    'package8-disabled-readback-diagnostic.py': (13766, '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9'),
    'package8-sdk14-source-upload.py': (10432, '15060e0a199b2cb077aef73e61d883733f0aaa76a7d3d46a225f8a624e7433ce'),
    'package8-sdk14-build-context.py': (12899, '2570397bf4dfd37d7becb2e7a5401e26fae6c28df5a764dbe5aca9d3ad648216'),
}
CLAIM = 'target-read-295b24c.claim'
RESULT = 'target-read-295b24c.json'
SERVICE = {'serviceAccountEmail': RUNTIME, 'availableMemory': '256Mi', 'availableCpu': '1',
           'timeoutSeconds': 30, 'minInstanceCount': 0, 'maxInstanceCount': 1,
           'maxInstanceRequestConcurrency': 1, 'ingressSettings': 'ALLOW_ALL'}
ENV = {'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT': RUNTIME, 'PAL_EMPLOYEE_LINK_ACTIVATION_MODE': 'disabled',
       'FIREBASE_CONFIG': '{"projectId":"pal-safety-hub-staging"}', 'GCLOUD_PROJECT': PROJECT,
       'FUNCTION_TARGET': FIRST, 'LOG_EXECUTION_ID': 'true'}
LABELS = {'firebase-functions-codebase': 'employee-link-v1', 'deployment-tool': 'cli-firebase',
          'deployment-callable': 'true'}


def require(value):
    if not value: raise ValueError('INVALID')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def equal(a, b):
    return type(a) is type(b) and canonical(a) == canonical(b)


def fields(value, expected):
    require(type(value) is dict)
    return {k: 'ABSENT' if k not in value else 'MATCH' if equal(value[k], v) else 'MISMATCH'
            for k, v in expected.items()}


def project_metadata(value):
    require(type(value) is dict and value.get('name') == FUNCTION and len(canonical(value)) <= 262144)
    build, service, labels = (value.get(k, {}) for k in ('buildConfig', 'serviceConfig', 'labels'))
    require(all(type(v) is dict for v in (build, service, labels)))
    env = service.get('environmentVariables', {})
    require(type(env) is dict)
    states = ('STATE_UNSPECIFIED', 'ACTIVE', 'FAILED', 'DEPLOYING', 'DELETING', 'UNKNOWN')
    state = value.get('state')
    require(type(state) is str and state in states)
    times = {}
    for key in ('createTime', 'updateTime'):
        text = value.get(key)
        require(type(text) is str and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z', text))
        times[key] = text
    selected = {k: value.get(k) for k in
                ('name', 'environment', 'state', 'createTime', 'updateTime', 'buildConfig', 'serviceConfig', 'labels')}
    known_build = {'runtime', 'entryPoint', 'environmentVariables', 'source', 'sourceProvenance',
                   'serviceAccount', 'dockerRepository', 'build', 'automaticUpdatePolicy',
                   'onDeployUpdatePolicy', 'dockerRegistry'}
    known_service = set(SERVICE) | {'environmentVariables', 'service', 'uri', 'revision',
                                  'allTrafficOnLatestRevision', 'secretEnvironmentVariables', 'secretVolumes'}
    return {
        'function': FUNCTION, 'projectionSchema': 'P8_TARGET_METADATA_V1',
        'fullResponseSha256': digest(value), 'selectedConfigurationSha256': digest(selected),
        'state': state, 'environmentGen2': value.get('environment') == 'GEN_2', **times,
        'buildFields': fields(build, {
            'runtime': 'nodejs22', 'entryPoint': FIRST,
            'environmentVariables': {'GOOGLE_NODE_RUN_SCRIPTS': ''},
            'serviceAccount': BUILDER,
            'dockerRepository': f'projects/{PROJECT}/locations/us-central1/repositories/pal-p8-build-artifacts'}),
        'serviceFields': fields(service, SERVICE), 'environmentFields': fields(env, ENV),
        'labelFields': fields(labels, LABELS),
        'sourceSha256': digest(build.get('source')),
        'buildReferencePresent': bool(build.get('build')),
        'runServiceReferencePresent': bool(service.get('service')),
        'revisionReferencePresent': bool(service.get('revision')),
        'triggerAbsentOrEmpty': value.get('eventTrigger', {}) == {},
        'secretEnvironmentAbsentOrEmpty': equal(service.get('secretEnvironmentVariables', []), []),
        'secretVolumesAbsentOrEmpty': equal(service.get('secretVolumes', []), []),
        'unknownBuildFieldCount': len(set(build) - known_build),
        'unknownServiceFieldCount': len(set(service) - known_service),
        'unknownEnvironmentFieldCount': len(set(env) - set(ENV)),
        'unknownLabelCount': len(set(labels) - set(LABELS) - {'firebase-functions-hash'}),
        'buildOrUpdateAuthorized': False, 'liveRunServiceAbsenceVerified': False,
    }


def execute(io):
    record = {'status': 'STOP', 'stage': 'CLAIM', 'cli': 0, 'httpGets': 0, 'retryAllowed': False}
    token = None
    try:
        io.claim()
        def command(args, cap=65536):
            require(record['cli'] < 3)
            record['cli'] += 1
            return io.command(args + ['--project=' + PROJECT, '--account=' + ACCOUNT], cap)
        record['stage'] = 'SESSION'
        require(command(['auth', 'list', '--filter=status:ACTIVE', '--format=value(account)'], 256)
                == (ACCOUNT + '\n').encode())
        io.context(io.parse(command(['config', 'list', '--format=json'])))
        raw = command(['auth', 'print-access-token'], 16384)
        require(re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,16382}\n', raw))
        token = raw[:-1].decode('ascii'); raw = None
        record['stage'] = 'FUNCTION'
        record['httpGets'] = 1
        record['metadata'] = project_metadata(io.get(token))
        record['status'] = 'TARGET_METADATA_READ_COMPLETE'
    except Exception:
        record['status'] = 'STOP'
    finally:
        token = None
    try:
        io.save(record)
    except Exception:
        record = {'status': 'STOP', 'stage': 'EVIDENCE', 'cli': record['cli'],
                  'httpGets': record['httpGets'], 'retryAllowed': False}
    print('P8_TARGET_READ|' + canonical(record).decode('ascii'))
    return 0 if record['status'] == 'TARGET_METADATA_READ_COMPLETE' else 1


def directory(path):
    s = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISDIR(s.st_mode)
            and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700)


class IO:
    def __init__(self):
        directory(ROOT); directory(ROOT / 'tools')
        self.modules = {}
        for name, (size, sha) in PINS.items():
            path = ROOT / 'tools' / name
            require(path.resolve(strict=True) == path)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                a = os.fstat(fd); raw = os.read(fd, size + 1); b = os.fstat(fd)
                require(stat.S_ISREG(a.st_mode) and a.st_uid == os.getuid()
                        and stat.S_IMODE(a.st_mode) == 0o600 and a.st_size == size
                        and len(raw) == size and hashlib.sha256(raw).hexdigest() == sha
                        and all(getattr(a, k) == getattr(b, k) for k in
                                ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')))
            finally:
                os.close(fd)
            module = types.ModuleType(name); module.__file__ = str(path)
            exec(compile(raw, str(path), 'exec'), module.__dict__)
            self.modules[name] = module
        self.transport = self.modules['package8-disabled-readback-diagnostic.py']
        self.transport.ROOT = ROOT
        self.upload = self.modules['package8-sdk14-source-upload.py']
        self.claimed = False

    def write(self, filename, value):
        require(filename in (CLAIM, RESULT)); directory(ROOT)
        raw = canonical(value) + b'\n'; require(len(raw) <= 32768)
        fd = os.open(ROOT / filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            require(stream.write(raw) == len(raw)); stream.flush(); os.fsync(stream.fileno())

    def claim(self):
        require(not self.claimed and not os.path.lexists(ROOT / RESULT))
        self.write(CLAIM, {'attemptConsumed': True, 'function': FUNCTION})
        self.claimed = True

    def save(self, value):
        require(self.claimed)
        self.write(RESULT, value)

    def command(self, args, cap):
        require(self.claimed)
        return self.transport.command([self.transport.GCLOUD, *args], cap)

    def parse(self, raw):
        return self.upload.parse(raw)

    def context(self, value):
        self.modules['package8-sdk14-build-context.py'].require_standard_context(value)
        require(value.get('core', {}).get('project') == PROJECT and value.get('core', {}).get('account') == ACCOUNT)
        for section in ('functions', 'builds', 'run', 'storage', 'iam'):
            require(value.get(section, {}) == {})

    def get(self, token):
        require(self.claimed)
        _, raw = self.upload.http_once('cloudfunctions.googleapis.com', '/v2/' + FUNCTION,
                                      None, {'Authorization': 'Bearer ' + token}, 'GET')
        return self.parse(raw)


def main():
    try:
        require(sys.argv[1:] == ['--read-once'])
        io = IO()
    except Exception:
        print('P8_TARGET_READ_STOP|LOCAL'); return 1
    return execute(io)


if __name__ == '__main__':
    sys.exit(main())
