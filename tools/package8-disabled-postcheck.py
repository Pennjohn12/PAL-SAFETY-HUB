"""Pure validators for the proposed seven-function disabled Staging deployment.

No network or mutation. An executor must acquire and retain real API responses;
passing synthetic fixtures is not deployment evidence or rollback authority.
"""
import re
from datetime import datetime

PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
REGION = 'us-central1'
RUNTIME = 'pal-staging-employee-link@' + PROJECT + '.iam.gserviceaccount.com'
BUILD_WORKER = '353920863212-compute@developer.gserviceaccount.com'
NAMES = ('createEmployeeLinkPendingV1', 'approveEmployeeLinkV1', 'revokeEmployeeLinkV1',
         'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1',
         'getMyLinkedEmployeeCenterV2', 'submitLinkedEmployeeFieldFormV2')


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def stamp(value):
    require(isinstance(value, str) and bool(re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z', value)), 'timestamp')
    return datetime.fromisoformat(value[:-1] + '+00:00')


def build_worker(value):
    # BuildConfig documents a service-account resource, not a bare email.
    require(value in {f'projects/{project}/serviceAccounts/{BUILD_WORKER}' for project in (PROJECT, NUMBER)}, 'build worker')
    return BUILD_WORKER


def verify_function(name, value):
    require(name in NAMES and isinstance(value, dict), 'function scope')
    require(value.get('name') == f'projects/{PROJECT}/locations/{REGION}/functions/{name}', 'function name')
    require(value.get('state') == 'ACTIVE' and value.get('environment') == 'GEN_2', 'function state')
    require(not value.get('eventTrigger'), 'unexpected trigger')
    require(value.get('labels', {}).get('deployment-codebase') == 'employee-link-v1', 'codebase')
    build = value.get('buildConfig', {})
    build_worker(build.get('serviceAccount'))
    require(build.get('runtime') == 'nodejs22' and build.get('entryPoint') == name, 'runtime/entry')
    require(bool(re.fullmatch(r'projects/(?:pal-safety-hub-staging|353920863212)/locations/us-central1/builds/[A-Za-z0-9_-]+', build.get('build', ''))), 'build identity')
    storage = build.get('source', {}).get('storageSource', {})
    require(all(isinstance(storage.get(k), str) and storage[k] for k in ('bucket', 'object', 'generation')), 'source identity')
    require(bool(re.fullmatch(r'[1-9][0-9]*', storage['generation'])), 'source generation')
    service = value.get('serviceConfig', {})
    require(service.get('serviceAccountEmail') == RUNTIME, 'runtime identity')
    require(service.get('availableMemory') == '256Mi' and service.get('availableCpu') == '1', 'resources')
    for field, expected in [('timeoutSeconds', 30), ('maxInstanceCount', 1), ('maxInstanceRequestConcurrency', 1)]:
        require(type(service.get(field)) is int and service[field] == expected, field)
    require(type(service.get('minInstanceCount', 0)) is int and service.get('minInstanceCount', 0) == 0, 'minimum instances')
    env = service.get('environmentVariables', {})
    require(env.get('PAL_EMPLOYEE_LINK_ACTIVATION_MODE') == 'disabled' and env.get('PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT') == RUNTIME, 'disabled environment')
    require(not service.get('secretEnvironmentVariables') and not service.get('secretVolumes'), 'unexpected secrets')
    require(service.get('service') in {f'projects/{p}/locations/{REGION}/services/{name.lower()}' for p in (PROJECT, NUMBER)}, 'Run binding')
    stamp(value.get('createTime')); stamp(value.get('updateTime'))
    return service['service']


def verify_run(name, value, function):
    bound = verify_function(name, function)
    require(isinstance(value, dict) and value.get('name') == bound, 'Run name')
    require(bool(re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}', value.get('uid', ''))), 'Run UID')
    generation = value.get('generation')
    require(isinstance(generation, str) and bool(re.fullmatch(r'[1-9][0-9]*', generation)), 'Run generation')
    require(value.get('observedGeneration') == generation and value.get('reconciling', False) is False, 'Run reconciliation')
    require(value.get('terminalCondition', {}).get('state') == 'CONDITION_SUCCEEDED', 'Run readiness')
    revision = value.get('latestReadyRevision')
    require(isinstance(revision, str) and revision.startswith(bound.rsplit('/services/', 1)[0] + '/revisions/' + name.lower() + '-'), 'Run revision')
    require(value.get('latestCreatedRevision') == revision, 'Run revision mismatch')
    traffic = value.get('trafficStatuses')
    require(isinstance(traffic, list) and len(traffic) == 1 and traffic[0].get('revision') == revision and type(traffic[0].get('percent')) is int and traffic[0]['percent'] == 100, 'Run traffic')
    require(value.get('invokerIamDisabled', False) is False, 'IAM check bypass')
    template = value.get('template', {})
    require(template.get('serviceAccount') == RUNTIME and template.get('timeout') == '30s', 'Run runtime')
    require(type(template.get('maxInstanceRequestConcurrency')) is int and template['maxInstanceRequestConcurrency'] == 1, 'Run concurrency')
    scaling = template.get('scaling', {})
    require(type(scaling.get('maxInstanceCount')) is int and scaling['maxInstanceCount'] == 1, 'Run maximum')
    require(type(scaling.get('minInstanceCount', 0)) is int and scaling.get('minInstanceCount', 0) == 0, 'Run minimum')
    require(not value.get('scaling'), 'service scaling override')
    containers = template.get('containers')
    require(isinstance(containers, list) and len(containers) == 1, 'container count')
    require(containers[0].get('resources', {}).get('limits') == {'cpu': '1', 'memory': '256Mi'}, 'Run resources')
    variables = containers[0].get('env', [])
    require(isinstance(variables, list), 'Run environment')
    for key, expected in [('PAL_EMPLOYEE_LINK_ACTIVATION_MODE', 'disabled'), ('PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT', RUNTIME)]:
        matches = [v for v in variables if isinstance(v, dict) and v.get('name') == key]
        require(len(matches) == 1 and matches[0].get('value') == expected and 'valueSource' not in matches[0], 'Run environment value')
    stamp(value.get('createTime')); stamp(value.get('updateTime'))


def verify_invoker(policy):
    require(isinstance(policy, dict), 'IAM schema')
    require(policy.get('bindings') == [{'role': 'roles/run.invoker', 'members': ['allUsers']}], 'public transport policy')


def verify_anonymous(status, body):
    require(status == 401 and isinstance(body, dict) and isinstance(body.get('error'), dict), 'anonymous response')
    require(body['error'].get('status') == 'UNAUTHENTICATED' and 'result' not in body, 'anonymous denial')


def creation_identity(name, function, run, started, completed):
    verify_run(name, run, function)
    start, end = stamp(started), stamp(completed)
    require(start <= end and start <= stamp(function['createTime']) <= end and start <= stamp(run['createTime']) <= end, 'creation window')
    return {'shortName': name, 'name': function['name'], 'createTime': function['createTime'],
            'updateTime': function['updateTime'], 'build': function['buildConfig']['build'],
            'source': function['buildConfig']['source'], 'buildServiceAccount':build_worker(function['buildConfig'].get('serviceAccount')),
            'runName': run['name'], 'runUid': run['uid'],
            'runCreateTime': run['createTime'], 'runGeneration': run['generation']}
