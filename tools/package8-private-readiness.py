"""Staging deployment readiness: metadata and caller ActAs test only, no grants."""
import hashlib
import json
import os
import shutil
from pathlib import Path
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


ROOT = Path('/home/jvpanettiere/.pal-p8-toolchain-node22-8f275be')
TREE_SHA = '2af96271e6049a508d39cb705926cced839812e5190d8f200c4a7e6133d26975'
CLI_FILES = {'lib/bin/firebase.js': {'size': 902, 'sha256': '1e05ff8373e5a5c7222475a0d90d4db58c85c2f281d44d4884bc96062288b864'}, 'lib/deploy/functions/backend.js': {'size': 15094, 'sha256': '1ee0f8d1769933e3d638d3beaabe8088df807d4793273fc4305c528284982299'}, 'lib/deploy/functions/checkIam.js': {'size': 9858, 'sha256': '40f25fcf498ec4f05051e5d753d68dc73f8cd585dd31123bee61d9e422e39690'}, 'lib/deploy/functions/prepare.js': {'size': 34218, 'sha256': '7cb3aeb6893d317d80db8d96e0e06e305fe1c01b51a248621065f9956453b94d'}, 'lib/deploy/functions/prepareFunctionsUpload.js': {'size': 5848, 'sha256': 'db73eefa9de70e77a0f8bb0f602e87e6a97c067fd8362f8931a54230803e07cb'}, 'lib/deploy/functions/release/fabricator.js': {'size': 40995, 'sha256': '34adc4107bacb3e21f51e854c79b5c2e1a8595683b94827df4afdab1e522f3de'}, 'lib/deploy/functions/runtimes/node/index.js': {'size': 10491, 'sha256': 'adc89488bb4c87808e90a54b94606c31873c010c24f76ca2b867bf2bfe8ccfa1'}, 'lib/functions/env.js': {'size': 11232, 'sha256': '4d547429dca789de69a247aa6f30ee223932783d622052af0a2dd444006bf0b7'}, 'lib/functions/projectConfig.js': {'size': 10100, 'sha256': '12d5ec943caf868c12af12e6ed6a2ec941c0fb21468ab8a864602fe761e074d7'}, 'lib/gcp/cloudfunctionsv2.js': {'size': 21376, 'sha256': 'c9fd8ed8e6faf0cad70051cdec048a7a222760384a14b45f5f01d38418d22752'}, 'package.json': {'size': 4176, 'sha256': '7a9ea289c57615c551196c1f45660cc4dff4ebcb8dbcf44feac7063b20f88a62'}}
NODE = str(ROOT / 'tools/node/bin/node')
FIREBASE = '/usr/local/node_packages/node_modules/firebase-tools/lib/bin/firebase.js'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
COMMANDS = {'node':[NODE], 'pnpm':[NODE,str(ROOT/'tools/pnpm/bin/pnpm.mjs')], 'firebase':[NODE,FIREBASE], 'gcloud':[GCLOUD]}
def sha(body): return hashlib.sha256(body).hexdigest()

def private_environment():
    return {'HOME':str(ROOT/'state/home'),'PATH':str(ROOT/'tools/bin')+':/usr/bin:/bin','LANG':'C.UTF-8','CI':'1','NO_UPDATE_NOTIFIER':'1','FIREBASE_CLI_DISABLE_UPDATE_CHECK':'true','XDG_CONFIG_HOME':str(ROOT/'state/config'),'XDG_CACHE_HOME':str(ROOT/'state/cache'),'TMPDIR':str(ROOT/'state/tmp'),'CLOUDSDK_CORE_PROJECT':PROJECT,'CLOUDSDK_CONFIG':'/home/jvpanettiere/.config/gcloud','CLOUDSDK_CORE_DISABLE_PROMPTS':'1','CLOUDSDK_PYTHON':'/usr/bin/python3.12'}

def verify_private():
    for directory in (ROOT,ROOT/'tools',ROOT/'state'):
        info=directory.lstat()
        if directory.resolve()!=directory or not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o700 or info.st_uid!=os.getuid():raise ValueError('private directory')
    for name,expected in [('RESULT',b'P8_PRIVATE_TOOLCHAIN_PASS\n'),('STARTED',b'P8_PRIVATE_TOOLCHAIN_STARTED\n')]:
        p=ROOT/name;info=p.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size!=len(expected) or p.read_bytes()!=expected:raise ValueError('marker')
    p=ROOT/'manifest.json';info=p.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size>200000:raise ValueError('manifest')
    body=p.read_bytes()
    if sha(body)!=TREE_SHA:raise ValueError('manifest hash')
    records=json.loads(body)
    if len(records)!=894:raise ValueError('count')
    verify_tree(ROOT/'tools',records)

def verify_tree(root,records):
    observed=set()
    for directory,dirs,files in os.walk(root,followlinks=False):
        for name in dirs:
            p=Path(directory)/name;info=p.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
                raise ValueError('directory')
        for name in files:
            p=Path(directory)/name;relative=p.relative_to(root).as_posix();observed.add(relative)
            if relative not in records:
                raise ValueError('extra')
            expected=records[relative];info=p.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=expected['mode'] or info.st_size!=expected['size'] or sha(p.read_bytes())!=expected['sha256']:
                raise ValueError('file')
    if observed!=set(records):raise ValueError('missing')


def run(args, cap=2097152, command="gcloud"):
    with subprocess.Popen(['/usr/bin/timeout', '--signal=TERM', '--kill-after=5s', '30s', *COMMANDS[command], *args], env=private_environment(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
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
    found = {'node':NODE,'firebase':FIREBASE,'pnpm':str(ROOT/'tools/bin/pnpm'),'gcloud':GCLOUD}[command]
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


def verify_cli():
    base=Path('/usr/local/node_packages/node_modules/firebase-tools')
    for relative,expected in CLI_FILES.items():
        path=base/relative
        if path.resolve(strict=True)!=path:raise ValueError('CLI path')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            before=os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_uid not in (0,os.getuid()) or before.st_mode&0o022 or before.st_size!=expected['size']:raise ValueError('CLI metadata')
            body=os.read(fd,expected['size']+1)
            after=os.fstat(fd)
            signature=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            if signature(before)!=signature(after) or len(body)!=expected['size'] or sha(body)!=expected['sha256']:raise ValueError('CLI bytes')
        finally:os.close(fd)


def main():
    stage = 'ARGUMENTS'
    token = None
    try:
        if len(sys.argv) != 1 or os.environ.get('CLOUDSDK_CORE_PROJECT') != PROJECT:
            raise ValueError('arguments')
        if os.environ.get('FIREBASE_CLI_DISABLE_UPDATE_CHECK') != 'true' or os.environ.get('NO_UPDATE_NOTIFIER') != '1':
            raise ValueError('update checks')
        stage = 'PRIVATE_TREE'
        verify_private()
        stage = 'TOOLCHAIN'
        tool_records = [tool_identity(command) for command in ('node','firebase','pnpm','gcloud')]
        stage = 'CLI_INTEGRITY'
        verify_cli()
        stage = 'VERSIONS'
        for command, expected in [('node', b'v22.23.2\n'), ('firebase', b'15.28.1\n'), ('pnpm', b'11.19.0\n')]:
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
        verify_private()
        verify_cli()
        print('P8_PRIVATE_READINESS_PASS')
        return 0
    except Exception:
        print('P8_PRIVATE_READINESS_STOP|' + stage)
        return 1
    finally:
        token = None

if __name__ == '__main__':
    sys.exit(main())
