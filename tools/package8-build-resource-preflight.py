"""Read only: discover exact Staging build resources; never read objects."""
import hashlib
import json
import re
import subprocess
import sys

PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
BUILD = 'pal-staging-employee-link-build@' + PROJECT + '.iam.gserviceaccount.com'
BUCKET_PATTERN = r'^gcf-v2-(sources|uploads)-353920863212-us-central1(?:\.cloudfunctions\.appspot\.com)?$'

def command(args):
    with subprocess.Popen(['timeout', '--signal=TERM', '--kill-after=5s', '40s', 'gcloud', *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        raw = child.stdout.read(2097153)
        if len(raw) > 2097152:
            child.terminate()
            raise ValueError('cap')
        if child.wait(timeout=45) != 0:
            raise ValueError('command')
    return raw

def query(args):
    return json.loads(command([*args, '--format=json']))

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

def policy(value):
    result = dict(value)
    result.pop('etag', None)
    result['bindings'] = sorted([{**b, 'members': sorted(b['members'])} for b in value.get('bindings', [])], key=lambda b: json.dumps(b, sort_keys=True))
    return result

def buckets(values):
    if not isinstance(values, list):
        raise ValueError('BUCKET_RESPONSE_TYPE')
    if not values:
        raise ValueError('BUCKETS_EMPTY')
    result = []
    for item in values:
        if not isinstance(item, dict):
            raise ValueError('BUCKET_ITEM_TYPE')
        name = item.get('name', '')
        if not re.fullmatch(BUCKET_PATTERN, name):
            raise ValueError('BUCKET_NAME')
        if 'projectNumber' not in item:
            raise ValueError('BUCKET_OWNER_MISSING')
        if str(item['projectNumber']) != NUMBER:
            raise ValueError('BUCKET_OWNER_MISMATCH')
        if item.get('location') != 'US-CENTRAL1' or item.get('storageClass') != 'STANDARD':
            raise ValueError('BUCKET_LOCATION_CLASS')
        result.append({'name': name, 'location': item['location'], 'storageClass': item['storageClass']})
    if not result or len(result) > 2 or len({x['name'] for x in result}) != len(result):
        raise ValueError('BUCKET_COUNT')
    return sorted(result, key=lambda x: x['name'])

def main():
    stage = 'ACCOUNT'
    try:
        account = command(['config', 'get-value', 'account']).decode().strip()
        if account != 'jvpanettiere@gmail.com':
            raise ValueError('account')
        stage = 'PROJECT'
        project = query(['projects', 'describe', PROJECT])
        if project.get('projectId') != PROJECT or str(project.get('projectNumber')) != NUMBER or project.get('lifecycleState') != 'ACTIVE':
            raise ValueError('project')
        stage = 'BUILD_ABSENCE'
        if query(['iam', 'service-accounts', 'list', '--project=' + PROJECT, '--filter=email=' + BUILD]) != []:
            raise ValueError('exists')
        stage = 'PROJECT_POLICY'
        project_policy = policy(query(['projects', 'get-iam-policy', PROJECT]))
        if any('serviceAccount:' + BUILD in b['members'] for b in project_policy['bindings']):
            raise ValueError('preexisting grant')
        stage = 'REPOSITORY'
        repo = query(['artifacts', 'repositories', 'describe', 'gcf-artifacts', '--location=us-central1', '--project=' + PROJECT])
        if repo.get('name') != 'projects/' + PROJECT + '/locations/us-central1/repositories/gcf-artifacts' or repo.get('format') != 'DOCKER':
            raise ValueError('repository')
        scanning = repo.get('vulnerabilityScanningConfig', {})
        if scanning.get('enablementConfig') != 'DISABLED':
            raise ValueError('scanning gate')
        stage = 'REPOSITORY_POLICY'
        repo_policy = policy(query(['artifacts', 'repositories', 'get-iam-policy', 'gcf-artifacts', '--location=us-central1', '--project=' + PROJECT]))
        stage = 'SOURCE_BUCKETS'
        found = buckets(query(['storage', 'buckets', 'list', '--raw', '--project=' + PROJECT, '--filter=name~' + BUCKET_PATTERN]))
        print('P8_BUILD_RESOURCE_PROJECT_IAM_SHA=' + digest(project_policy))
        print('P8_BUILD_RESOURCE_REPO_IAM_SHA=' + digest(repo_policy))
        print('P8_BUILD_RESOURCE_REPO_SCAN_DISABLED')
        for value in found:
            print('P8_BUILD_RESOURCE_BUCKET=' + json.dumps(value, sort_keys=True, separators=(',', ':')))
        print('P8_BUILD_RESOURCE_PREFLIGHT_PASS')
        return 0
    except Exception as error:
        print('P8_BUILD_RESOURCE_STOP|' + stage)
        reason = str(error)
        allowed = {'cap', 'command', 'BUCKET_RESPONSE_TYPE', 'BUCKETS_EMPTY', 'BUCKET_ITEM_TYPE', 'BUCKET_NAME', 'BUCKET_OWNER_MISSING', 'BUCKET_OWNER_MISMATCH', 'BUCKET_LOCATION_CLASS', 'BUCKET_COUNT'}
        print('P8_BUILD_RESOURCE_REASON=' + (reason if reason in allowed else 'UNCLASSIFIED'))
        return 1

if __name__ == '__main__':
    sys.exit(main())
