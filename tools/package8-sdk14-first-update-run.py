"""UNRUN. Approval-gated one existing disabled Function update, never a retry.

All imported definitions and source bytes come from one verified private capsule.
No historical loader/main, permission writer, upload or cleanup is invoked.
"""
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import time
import types
from urllib.parse import quote

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-first-update-46bea39')
PROJECT = 'pal-safety-hub-staging'
ACCOUNT = 'jvpanettiere@gmail.com'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
CAP = 2 * 1024 * 1024
PINS = {
    'tools/package8-sdk14-first-update-flow.py': (16180, '10d646d55ca8196a177d2fcd628cf19740324b8c567afdd399a8c7d0fb11ff07'),
    'tools/package8-sdk14-first-update-plan.py': (14048, '10fe98f5c78cdff01274bf3edc23e82d1fd8b67b951048b3ab4c7fcc7d77f678'),
    'tools/package8-sdk14-runtime-initialization.py': (7594, 'f4e102269309089509b8118bebdbae8823e1966752b2bce02ced4ca8f8a3cee1'),
    'tools/package8-sdk14-update-contract.py': (6695, '58ce4f4b54d65ca66cb56f0d0d97b44a5ce963b163e34a84df420eef497ffdd0'),
    'tools/package8-sdk14-update-postcheck.py': (7759, '312a014e7ac7ff33334ce7f2343be58bf6af36df7cfe934c72341b78e5a23d2c'),
    'tools/package8-sdk14-upload-check.py': (6285, 'c4ccb2e31b1461a9c2f54c9a5c789c9489db58e3a6c51d50916d11219979d450'),
    'tools/package8-disabled-postcheck.py': (7453, '9f2dbfb141459b55978e8ec8a21971bea5ea3d64e08eb52ec7363828535fe666'),
    'tools/package8-sdk14-build-context.py': (12899, '2570397bf4dfd37d7becb2e7a5401e26fae6c28df5a764dbe5aca9d3ad648216'),
    'tools/package8-sdk14-builder-base-access.py': (12705, 'f200c27e4d0de1d0f07b9b4fea6cfd568345af805f2b9aa11dc959d032b040eb'),
    'tools/package8-sdk14-source-read-grants.py': (12712, '3186421650637887bd12838dbff2c366dcc0ab01cf79a86b934f4293f99cc5ed'),
    'tools/package8-sdk14-source-access-review.py': (9741, '636a86c2b7838717f7f3e427a9f3a1604f3367fc2b05fec3f25e66457458bdf1'),
    'tools/package8-sdk14-source-upload.py': (10432, '15060e0a199b2cb077aef73e61d883733f0aaa76a7d3d46a225f8a624e7433ce'),
    'tools/package8-disabled-readback-diagnostic.py': (13766, '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9'),
    'output/package8-sdk14-disabled-4cc931d/manifest.json': (4996, 'c17753a4e16883e48c3b995986b4898388dba9e2b92529655e1ce4daea0c1578'),
    'source.zip': (153824, '57492250653291819b2c02d778defb5f25797c8299106e7deae85845f7e8a30c'),
}
RUNNER = 'tools/package8-sdk14-first-update-run.py'
DIRECTORIES = ('tools', 'output', 'output/package8-sdk14-disabled-4cc931d')
OBSERVATIONS = frozenset(('LOCAL ACCOUNT CONTEXT PROJECT TOKEN FUNCTION_READ FUNCTION_PATCH OPERATION_POLL '
    'RUN_SERVICE RUN_POLICY RUN_REVISION BUILD_READ UPLOAD_IAM MANAGED_IAM MANAGED_SOURCE_METADATA '
    'projectPolicy repositoryPolicy builder runtime repository FUNCTIONS_INVENTORY RUN_CENTRAL RUN_EAST '
    'builderKeys runtimeKeys builderPolicy runtimePolicy uploadBucket managedBucket sourceMetadata').split())


def require(ok):
    if not ok: raise ValueError('INVALID')


def directory(path):
    s = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISDIR(s.st_mode)
            and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700)


def read_pinned(path, size, sha):
    require(path.resolve(strict=True) == path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        a = os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_uid == os.getuid()
                and stat.S_IMODE(a.st_mode) == 0o600 and a.st_size == size)
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(size + 1)
        b = os.fstat(fd)
        require(len(raw) == size and hashlib.sha256(raw).hexdigest() == sha and all(
            getattr(a, k) == getattr(b, k) for k in
            ('st_dev', 'st_ino', 'st_size', 'st_uid', 'st_mode', 'st_mtime_ns', 'st_ctime_ns')))
        return raw
    finally:
        os.close(fd)


def load():
    directory(ROOT)
    for name in DIRECTORIES: directory(ROOT / name)
    expected = set(PINS) | {RUNNER}
    seen = set()
    for parent, dirs, files in os.walk(ROOT, followlinks=False):
        for name in dirs:
            path = Path(parent) / name
            require(path.relative_to(ROOT).as_posix() in DIRECTORIES)
            directory(path)
        seen.update((Path(parent) / name).relative_to(ROOT).as_posix() for name in files)
    require(seen == expected)
    # The transfer/bootstrap must separately bind this runner's own reviewed hash.
    source = {name: read_pinned(ROOT / name, *pin) for name, pin in PINS.items()}

    def definitions(name):
        key = 'tools/' + name
        module = types.ModuleType(name)
        module.__file__ = str(ROOT / key)
        exec(compile(source[key], str(ROOT / key), 'exec'), module.__dict__)
        return module

    flow = definitions('package8-sdk14-first-update-flow.py')
    upload = definitions('package8-sdk14-source-upload.py')
    transport = definitions('package8-disabled-readback-diagnostic.py')
    transport.ROOT = ROOT
    return flow, upload, transport, source['source.zip']


class CloudIO:
    def __init__(self, flow, upload, transport):
        self.flow, self.plan, self.upload, self.transport = flow, flow.plan, upload, transport
        self.token = None
        self.cli = self.http = self.patch_attempts = 0
        self.claimed = False
        self.patch_sent = False
        self.operation_name = None
        self.before = None
        self.observation = 'LOCAL'
        self.started = time.monotonic()

    def monotonic(self): return time.monotonic()
    def utc(self): return datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')
    def sleep(self, seconds):
        require(seconds == self.flow.POLL_SECONDS)
        time.sleep(seconds)

    def budget(self):
        require(0 <= time.monotonic() - self.started < self.flow.TOTAL_SECONDS)

    def save(self, name, value):
        allowed = {'attempt.claim', 'preflight.json', 'patch-attempt.json', 'receipt.json', 'failure.json'}
        allowed |= {f'operation-{i:03d}.json' for i in range(self.flow.MAX_POLLS + 1)}
        require(name in allowed); directory(ROOT)
        raw = self.plan.canonical(value) + b'\n'; require(len(raw) <= CAP)
        fd = os.open(ROOT / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            require(stream.write(raw) == len(raw)); stream.flush(); os.fsync(stream.fileno())

    def command(self, args, cap=CAP):
        self.budget(); require(self.claimed and self.cli < 40)
        self.cli += 1
        return self.transport.command([GCLOUD, *args], cap)

    def read(self, args, fields=None):
        return self.upload.parse(self.command([*args, '--project=' + PROJECT, '--account=' + ACCOUNT,
             '--format=' + ('json(' + fields + ')' if fields else 'json')]))

    def claim(self, record):
        require(not self.claimed)
        self.save('attempt.claim', record); self.claimed = True
        self.observation = 'ACCOUNT'
        require(self.command(['auth', 'list', '--filter=status:ACTIVE', '--format=value(account)',
                              '--project=' + PROJECT], 256) == (ACCOUNT + '\n').encode())
        self.observation = 'CONTEXT'; config = self.read(['config', 'list'])
        self.flow.context.require_standard_context(config)
        require(config.get('core', {}).get('project') == PROJECT and config.get('core', {}).get('account') == ACCOUNT)
        for section in ('storage', 'iam', 'functions', 'builds', 'run'):
            require(type(config.get(section, {})) is dict and not config.get(section, {}))
        self.observation = 'PROJECT'
        p = self.read(['projects', 'describe', PROJECT], 'projectId,projectNumber,lifecycleState')
        require(type(p) is dict and p.get('projectId') == PROJECT
                and str(p.get('projectNumber')) == self.plan.NUMBER and p.get('lifecycleState') == 'ACTIVE')
        self.observation = 'TOKEN'
        raw = self.command(['auth', 'print-access-token', '--account=' + ACCOUNT, '--project=' + PROJECT], 16384)
        require(re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,16382}\n', raw))
        self.token = raw[:-1].decode('ascii')

    def api(self, host, path, body=None, method='GET'):
        self.budget()
        require(self.claimed and self.token is not None and self.http < 60)
        require(host in ('cloudfunctions.googleapis.com', 'run.googleapis.com',
                         'cloudbuild.googleapis.com', 'storage.googleapis.com'))
        require(method in ('GET', 'PATCH') and (body is None if method == 'GET' else type(body) is bytes))
        function_path = '/v2/' + self.plan.FUNCTION
        service_path = f'/v2/projects/{PROJECT}/locations/us-central1/services/{self.plan.FIRST.lower()}'
        if method == 'PATCH':
            self.observation = 'FUNCTION_PATCH'
            require(host == 'cloudfunctions.googleapis.com' and self.patch_attempts == 1 and not self.patch_sent
                    and path == function_path + '?updateMask=' + quote(','.join(self.plan.init.MASK), safe=''))
            self.patch_sent = True
        elif host == 'cloudfunctions.googleapis.com':
            self.observation = 'FUNCTION_READ' if path == function_path else 'OPERATION_POLL'
            require(path == function_path or self.operation_name is not None and path == '/v2/' + self.operation_name)
        elif host == 'run.googleapis.com':
            self.observation = 'RUN_SERVICE' if path == service_path else 'RUN_POLICY' if ':getIamPolicy?' in path else 'RUN_REVISION'
            if path not in (service_path, service_path + ':getIamPolicy?options.requestedPolicyVersion=3'):
                require(path.startswith('/v2/') and '/v2/' + self.plan.revision_resource(path[4:]) == path)
        elif host == 'cloudbuild.googleapis.com':
            self.observation = 'BUILD_READ'
            require(path.startswith('/v1/') and '/v1/' + self.plan.resource(path[4:], 'builds') == path)
        else:
            self.observation = 'UPLOAD_IAM' if path == '/storage/v1/b/' + self.plan.SOURCE['bucket'] + '/iam?optionsRequestedPolicyVersion=3' else 'MANAGED_IAM' if '/iam?' in path else 'MANAGED_SOURCE_METADATA'
            policies = {'/storage/v1/b/' + t[0] + '/iam?optionsRequestedPolicyVersion=3'
                        for t in self.flow.grants.TARGETS.values()}
            if path not in policies:
                prefix = '/storage/v1/b/' + self.plan.MANAGED_BUCKET + '/o/' + quote(self.plan.MANAGED_OBJECT, safe='')
                require(type(path) is str and re.fullmatch(re.escape(prefix)
                    + r'\?generation=[1-9][0-9]{0,19}&fields=bucket,name,generation,size,md5Hash,contentType,timeCreated', path))
        self.http += 1
        _, raw = self.upload.http_once(host, path, body,
            {'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json'}, method)
        return self.upload.parse(raw)

    def first_function(self):
        value = self.api('cloudfunctions.googleapis.com', '/v2/' + self.plan.FUNCTION)
        if self.before is None: self.before = copy_value(value, self.plan)
        return value

    def snapshot(self):
        g = self.flow.grants
        queries = {
            'projectPolicy': ['projects', 'get-iam-policy', PROJECT],
            'repositoryPolicy': ['artifacts', 'repositories', 'get-iam-policy', 'pal-p8-build-artifacts', '--location=us-central1'],
            'builder': ['iam', 'service-accounts', 'describe', g.BUILDER],
            'runtime': ['iam', 'service-accounts', 'describe', self.plan.init.contract.RUNTIME],
            'repository': ['artifacts', 'repositories', 'describe', 'pal-p8-build-artifacts', '--location=us-central1'],
            'FUNCTIONS_INVENTORY': ['functions', 'list', '--regions=us-central1,us-east1'],
            'RUN_CENTRAL': ['run', 'services', 'list', '--platform=managed', '--region=us-central1'],
            'RUN_EAST': ['run', 'services', 'list', '--platform=managed', '--region=us-east1'],
        }
        for key, email in (('builder', g.BUILDER), ('runtime', self.plan.init.contract.RUNTIME)):
            queries[key + 'Keys'] = ['iam', 'service-accounts', 'keys', 'list', '--iam-account=' + email, '--managed-by=user']
            queries[key + 'Policy'] = ['iam', 'service-accounts', 'get-iam-policy', email]
        result = {}
        for label, args in queries.items():
            self.observation = label
            result[label] = self.read(args)
        for target in ('upload', 'managed'):
            bucket = g.TARGETS[target][0]
            self.observation = target + 'Bucket'
            result[target + 'Bucket'] = self.read(['storage', 'buckets', 'describe', 'gs://' + bucket, '--raw'],
                                                  self.flow.SOURCE_REVIEW.BUCKET_FIELDS)
            result[target + 'Policy'] = self.api('storage.googleapis.com',
                '/storage/v1/b/' + bucket + '/iam?optionsRequestedPolicyVersion=3')
        s = self.plan.SOURCE
        self.observation = 'sourceMetadata'
        result['sourceMetadata'] = self.read(['storage', 'objects', 'describe',
            'gs://' + s['bucket'] + '/' + s['object'] + '#' + s['generation'], '--raw'], self.flow.SOURCE_REVIEW.OBJECT_FIELDS)
        return result

    def patch(self, body, mask):
        require(self.patch_attempts == 0 and self.before is not None)
        expected = self.plan.make_request(self.before, read_pinned(ROOT / 'source.zip', *PINS['source.zip']))
        require(self.plan.init.same(body, expected['body']) and mask == expected['mask'])
        self.patch_attempts = 1
        value = self.api('cloudfunctions.googleapis.com', '/v2/' + self.plan.FUNCTION + '?updateMask=' + quote(mask, safe=''),
                         self.plan.canonical(body), 'PATCH')
        self.operation_name = self.flow.operation(value)['name']
        return value

    def poll(self, name):
        require(self.operation_name is not None and name == self.operation_name)
        return self.api('cloudfunctions.googleapis.com', '/v2/' + name)

    def collect(self):
        after = self.first_function()
        service = f'projects/{PROJECT}/locations/us-central1/services/{self.plan.FIRST.lower()}'
        run = self.api('run.googleapis.com', '/v2/' + service)
        private = self.api('run.googleapis.com', '/v2/' + service + ':getIamPolicy?options.requestedPolicyVersion=3')
        # Validate every server-derived resource BEFORE using it as a GET path.
        name = self.plan.resource(after.get('buildConfig', {}).get('build'), 'builds')
        build = self.api('cloudbuild.googleapis.com', '/v1/' + name)
        rev = self.plan.revision_resource(run.get('latestReadyRevision'))
        revision = self.api('run.googleapis.com', '/v2/' + rev)
        resolved = self.plan.resolved_source(build.get('sourceProvenance'))
        managed = None
        if not self.plan.init.same(resolved, self.plan.SOURCE):
            path = '/storage/v1/b/' + resolved['bucket'] + '/o/' + quote(resolved['object'], safe='')
            path += '?generation=' + resolved['generation'] + '&fields=bucket,name,generation,size,md5Hash,contentType,timeCreated'
            managed = self.api('storage.googleapis.com', path)
        return {'after': after, 'run': run, 'policy': private, 'build': build,
                'managed_metadata': managed, 'revision': revision}


def copy_value(value, plan):
    # JSON roundtrip via the same strict parser is unnecessary: this produces a
    # separate bounded primitive-only object without importing application code.
    import copy
    require(len(plan.canonical(value)) <= CAP)
    return copy.deepcopy(value)


def main():
    if sys.argv[1:] != ['--update-first-disabled-once']:
        print('P8_FIRST_UPDATE_STOP|ARGUMENT'); return 1
    io = None
    try:
        flow, upload, transport, payload = load()
        io = CloudIO(flow, upload, transport)
        result = flow.Once().run(io, payload)
        print('P8_FIRST_UPDATE_RESULT|' + flow.plan.canonical(result).decode('ascii'))
        print('P8_FIRST_UPDATE_COUNTS|CLI=' + str(io.cli) + '|HTTP=' + str(io.http) + '|PATCH=' + str(io.patch_attempts))
        print('P8_FIRST_UPDATE_OBSERVATION|' + (io.observation if io.observation in OBSERVATIONS else 'LOCAL'))
        if result['status'] == 'FLOW_CHECKS_PASS':
            print('P8_FIRST_UPDATE_CHECKS_PASS_PENDING_REVIEW'); return 0
        print('P8_FIRST_UPDATE_PRESERVE_NO_RETRY'); return 1
    except Exception:
        print('P8_FIRST_UPDATE_STOP|CAPSULE_OR_OUTPUT'); return 1
    finally:
        if io is not None: io.token = None


if __name__ == '__main__': sys.exit(main())
