"""Approval-gated: create only the zero-key P8 runtime SA and logging role."""
import copy
import hashlib
import json
import subprocess
import sys

PROJECT = 'pal-safety-hub-staging'
ACCOUNT = 'jvpanettiere@gmail.com'
SA_ID = 'pal-staging-employee-link'
SA = SA_ID + '@' + PROJECT + '.iam.gserviceaccount.com'
MEMBER = 'serviceAccount:' + SA
ROLE = 'roles/logging.logWriter'
EXPECTED_IAM = 'b288282e9e788c5761d01a8234b85e4a376209ae3c0008fb55476ad05c7b545b'
FILTER = '{version:(.version // 1),bindings:((.bindings // []) | map({role,members:(.members // [] | sort),conditionHash:((.condition // {}) | tojson | @base64)}) | sort_by(.role,.members))}'

def command(args, cap=2097152):
    with subprocess.Popen(['timeout', '--signal=TERM', '--kill-after=5s', '45s', 'gcloud', *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        raw = child.stdout.read(cap + 1)
        if len(raw) > cap:
            child.terminate()
            raise ValueError('cap')
        if child.wait(timeout=50) != 0:
            raise ValueError('process')
        return raw

def query(args):
    return json.loads(command([*args, '--format=json']))

def normalized(policy):
    value = copy.deepcopy(policy)
    value.pop('etag', None)
    value['bindings'] = sorted([{**b, 'members': sorted(b['members'])} for b in value.get('bindings', [])], key=lambda b: json.dumps(b, sort_keys=True))
    return value

def verify_delta(before, after):
    restored = copy.deepcopy(after)
    found = 0
    kept = []
    for binding in restored.get('bindings', []):
        members = binding.get('members', [])
        if MEMBER in members:
            if binding.get('role') != ROLE or 'condition' in binding or members.count(MEMBER) != 1:
                raise ValueError('unexpected grant')
            found += 1
            binding['members'] = [m for m in members if m != MEMBER]
        if binding.get('members'):
            kept.append(binding)
    restored['bindings'] = kept
    if found != 1 or normalized(restored) != normalized(before):
        raise ValueError('policy delta')

def main():
    stage = 'ACCOUNT'
    try:
        if sys.argv != [sys.argv[0], '--approved-create-and-log-only']:
            raise ValueError('approval gate')
        if command(['config', 'get-value', 'account'], 256).decode().strip() != ACCOUNT:
            raise ValueError('account')
        stage = 'PROJECT'
        project = query(['projects', 'describe', PROJECT])
        if project.get('projectId') != PROJECT or str(project.get('projectNumber')) != '353920863212' or project.get('lifecycleState') != 'ACTIVE':
            raise ValueError('project')
        stage = 'ABSENCE'
        if query(['iam', 'service-accounts', 'list', '--project=' + PROJECT, '--filter=email=' + SA]) != []:
            raise ValueError('exists')
        stage = 'POLICY_PREFLIGHT'
        before = query(['projects', 'get-iam-policy', PROJECT])
        canonical = subprocess.run(['jq', '-S', FILTER], input=json.dumps(before).encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=True).stdout
        if hashlib.sha256(canonical).hexdigest() != EXPECTED_IAM or MEMBER in [m for b in before.get('bindings', []) for m in b.get('members', [])]:
            raise ValueError('drift')
        stage = 'CREATE_SA'
        created = query(['iam', 'service-accounts', 'create', SA_ID, '--project=' + PROJECT, '--display-name=Package 8 disabled employee linking'])
        if created.get('email') != SA or created.get('projectId') != PROJECT:
            raise ValueError('created identity')
        print('P8_IAM_CREATED_ZERO_ROLE_SA', flush=True)
        stage = 'GRANT_LOGGING'
        query(['projects', 'add-iam-policy-binding', PROJECT, '--member=' + MEMBER, '--role=' + ROLE, '--condition=None', '--quiet'])
        stage = 'VERIFY_PROJECT_POLICY'
        after = query(['projects', 'get-iam-policy', PROJECT])
        verify_delta(before, after)
        stage = 'VERIFY_RESOURCE_POLICY'
        resource = query(['iam', 'service-accounts', 'get-iam-policy', SA, '--project=' + PROJECT])
        if resource.get('bindings', []) != []:
            raise ValueError('resource policy')
        stage = 'VERIFY_KEYS'
        if query(['iam', 'service-accounts', 'keys', 'list', '--iam-account=' + SA, '--project=' + PROJECT, '--managed-by=user']) != []:
            raise ValueError('keys')
        print('P8_IAM_LOGGING_ONLY_ZERO_KEYS_PASS')
        return 0
    except Exception:
        print('P8_IAM_STOP|' + stage)
        return 1

if __name__ == '__main__':
    sys.exit(main())
