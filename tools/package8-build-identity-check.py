"""One bounded Staging build/platform identity read; no grants or data access."""
import hashlib
import json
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

def run(args, cap=2097152):
    with subprocess.Popen(['timeout', '--signal=TERM', '--kill-after=5s', '30s', 'gcloud', *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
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

def main():
    stage = 'ACCOUNT'
    try:
        if run(['config', 'get-value', 'account'], 256).decode().strip() != ACCOUNT:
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
        stage = 'P7_BUILD'
        function = json.loads(run(['functions', 'describe', 'assignUserRoleV1', '--gen2', '--region=us-central1', '--project=' + PROJECT, '--format=json']))
        if function.get('name') != f'projects/{PROJECT}/locations/us-central1/functions/assignUserRoleV1':
            raise ValueError('function')
        historical = sa_name(function.get('buildConfig', {}).get('serviceAccount'))
        stage = 'PROJECT_IAM'
        policy = json.loads(run(['projects', 'get-iam-policy', PROJECT, '--format=json']))
        identities = {label: 'serviceAccount:' + email for label, email in AGENTS.items()}
        identities['DEPLOYER'] = 'user:' + ACCOUNT
        if worker != 'ABSENT':
            identities['DEFAULT_WORKER'] = 'serviceAccount:' + worker
        output = [f'P8_BUILD_DEFAULT|{worker}', f'P8_EXISTING_P7_BUILD|{historical}', *role_records(policy, identities)]
        if sum(len(line) for line in output) > 8192:
            raise ValueError('output cap')
        print('\n'.join(output))
        print('P8_BUILD_IDENTITY_PASS')
        return 0
    except Exception:
        print('P8_BUILD_IDENTITY_FAIL|' + stage)
        return 1

if __name__ == '__main__':
    sys.exit(main())
