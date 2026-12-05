"""Staging deployment readiness: metadata and caller ActAs test only, no grants."""
import hashlib
import json
import os
import shutil
import stat
import urllib.request
import re
import subprocess
import sys

PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
ACCOUNT = 'jvpanettiere@gmail.com'
AGENTS = {
    'FUNCTIONS': f'service-{NUMBER}@gcf-admin-robot.iam.gserviceaccount.com',
    'RUN': f'service-{NUMBER}@serverless-robot-prod.iam.gserviceaccount.com',
    'BUILD': f'service-{NUMBER}@gcp-sa-cloudbuild.iam.gserviceaccount.com',
    'ARTIFACT': f'service-{NUMBER}@gcp-sa-artifactregistry.iam.gserviceaccount.com',
}

def run(args, cap=2097152, command="gcloud"):
    with subprocess.Popen(['timeout', '--signal=TERM', '--kill-after=5s', '30s', command, *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        raw = child.stdout.read(cap + 1)
        if len(raw) > cap:
            child.terminate()
            raise ValueError('cap')
        if child.wait(timeout=35) != 0:
            raise ValueError('process')
        return raw

def sa_name(value):
    if value in (None, ''):
        return 'ABSENT'
    if not isinstance(value, str):
        raise ValueError('identity')
    value = re.sub(r'^projects/(?:pal-safety-hub-staging|353920863212)/serviceAccounts/', '', value)
    if value not in [f'{NUMBER}@cloudbuild.gserviceaccount.com', f'{NUMBER}-compute@developer.gserviceaccount.com'] and not re.fullmatch(r'[a-z][a-z0-9-]{4,28}[a-z0-9]@pal-safety-hub-staging\.iam\.gserviceaccount\.com', value):
        raise ValueError('identity')
    return value

def role_records(policy, identities):
    if not isinstance(policy, dict) or not isinstance(policy.get('bindings'), list) or len(policy['bindings']) > 256:
        raise ValueError('policy')
    output = []
    for label, member in identities.items():
        matched = []
        for binding in policy['bindings']:
            if not isinstance(binding, dict) or not isinstance(binding.get('members'), list):
                raise ValueError('binding')
            if member not in binding['members']:
                continue
            role = binding.get('role')
            if not isinstance(role, str) or not re.fullmatch(r'(roles/[A-Za-z0-9_.]+|projects/pal-safety-hub-staging/roles/[A-Za-z0-9_.]+)', role):
                raise ValueError('role')
            condition = binding.get('condition')
            if condition is not None and not isinstance(condition, dict):
                raise ValueError('condition')
            digest = 'NONE' if condition is None else hashlib.sha256(json.dumps(condition, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            matched.append(role + ':' + digest)
        output.append('P8_PLATFORM_ROLES|' + label + '|' + str(len(matched)) + '|' + ','.join(sorted(matched)))
    return output


RUNTIME = 'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'
WORKER = NUMBER + '-compute@developer.gserviceaccount.com'
PERMISSION = 'iam.serviceAccounts.actAs'
ACTAS_URL = 'https://iam.googleapis.com/v1/projects/' + PROJECT + '/serviceAccounts/' + RUNTIME + ':testIamPermissions'

def tool_identity(command):
    found = shutil.which(command)
    if not found:
        raise ValueError('tool absent')
    path = os.path.realpath(found)
    if not re.fullmatch(r'/(?:usr|opt|google|home/jvpanettiere)/[A-Za-z0-9_./+-]+', path):
        raise ValueError('tool path')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022 or not info.st_mode & 0o111 or not 0 < info.st_size <= 268435456:
            raise ValueError('tool metadata')
        digest = hashlib.sha256()
        size = 0
        while True:
            block = os.read(fd, 1048576)
            if not block:
                break
            size += len(block)
            if size > info.st_size:
                raise ValueError('tool changed')
            digest.update(block)
        after = os.fstat(fd)
        signature = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        if size != info.st_size or signature(after) != signature(info):
            raise ValueError('tool changed')
        return f'P8_TOOL|{command}|{path}|UID_{info.st_uid}|MODE_{stat.S_IMODE(info.st_mode):o}|BYTES_{size}|SHA_{digest.hexdigest()}'
    finally:
        os.close(fd)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError('redirect')

def test_runtime_actas(opener, token):
    request = urllib.request.Request(ACTAS_URL, method='POST',
        data=b'{"permissions":["iam.serviceAccounts.actAs"]}',
        headers={'Authorization':'Bearer ' + token, 'Content-Type':'application/json', 'Accept-Encoding':'identity'})
    with opener.open(request, timeout=20) as response:
        if response.status != 200 or response.geturl() != ACTAS_URL:
            raise ValueError('response')
        if response.headers.get('Content-Encoding','identity') != 'identity' or response.headers.get('Content-Type','').split(';',1)[0].strip().lower() != 'application/json':
            raise ValueError('encoding')
        data = response.read(4097)
        if not data or len(data) > 4096:
            raise ValueError('cap')
        value = json.loads(data)
        if not isinstance(value,dict) or value.get('permissions') != [PERMISSION]:
            raise ValueError('permission')

def main():
    stage = 'ARGUMENTS'
    token = None
    try:
        if len(sys.argv) != 1 or os.environ.get('CLOUDSDK_CORE_PROJECT') != PROJECT:
            raise ValueError('arguments')
        if os.environ.get('FIREBASE_CLI_DISABLE_UPDATE_CHECK') != 'true' or os.environ.get('NO_UPDATE_NOTIFIER') != '1':
            raise ValueError('update checks')
        stage = 'TOOLCHAIN'
        tool_records = [tool_identity(command) for command in ('node','firebase','pnpm')]
        stage = 'VERSIONS'
        for command, expected in [('node', b'v24.19.0\n'), ('firebase', b'15.27.0\n'), ('pnpm', b'11.19.0\n')]:
            if run(['--version'], 256, command) != expected:
                raise ValueError('version')
        stage = 'ACCOUNT'
        if run(['auth', 'list', '--filter=status:ACTIVE', '--format=value(account)'], 256) != (ACCOUNT + '\n').encode():
            raise ValueError('account')
        stage = 'PROJECT'
        project = json.loads(run(['projects', 'describe', PROJECT, '--format=json']))
        if project.get('projectId') != PROJECT or str(project.get('projectNumber')) != NUMBER or project.get('lifecycleState') != 'ACTIVE':
            raise ValueError('project')
        stage = 'BUILD_DEFAULT'
        default = json.loads(run(['builds', 'get-default-service-account', '--region=us-central1', '--project=' + PROJECT, '--format=json']))
        if not isinstance(default, dict) or default.get('name') not in [f'projects/{p}/locations/us-central1/defaultServiceAccount' for p in (PROJECT, NUMBER)]:
            raise ValueError('default')
        worker = sa_name(default.get('serviceAccountEmail'))
        if worker != WORKER:
            raise ValueError('worker drift')
        stage = 'P7_BUILD'
        function = json.loads(run(['functions', 'describe', 'assignUserRoleV1', '--gen2', '--region=us-central1', '--project=' + PROJECT, '--format=json']))
        if function.get('name') != f'projects/{PROJECT}/locations/us-central1/functions/assignUserRoleV1':
            raise ValueError('function')
        historical = sa_name(function.get('buildConfig', {}).get('serviceAccount'))
        if historical != WORKER:
            raise ValueError('historical worker drift')
        stage = 'PROJECT_IAM'
        policy = json.loads(run(['projects', 'get-iam-policy', PROJECT, '--format=json']))
        identities = {label: 'serviceAccount:' + email for label, email in AGENTS.items()}
        identities['DEPLOYER'] = 'user:' + ACCOUNT
        if worker != 'ABSENT':
            identities['DEFAULT_WORKER'] = 'serviceAccount:' + worker
        output = [*tool_records, f'P8_BUILD_DEFAULT|{worker}', f'P8_EXISTING_P7_BUILD|{historical}', *role_records(policy, identities)]
        if sum(len(line) for line in output) > 8192:
            raise ValueError('output cap')
        stage = 'RUNTIME_ACTAS'
        raw = run(['auth', 'print-access-token', '--account=' + ACCOUNT], 4096)
        if not re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,4095}\n', raw):
            raise ValueError('token')
        token = raw[:-1].decode('ascii')
        raw = None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        test_runtime_actas(opener, token)
        token = None
        print('\n'.join(output))
        print('P8_DEPLOY_PREFLIGHT_PASS')
        return 0
    except Exception:
        print('P8_DEPLOY_PREFLIGHT_STOP|' + stage)
        return 1
    finally:
        token = None

if __name__ == '__main__':
    sys.exit(main())
