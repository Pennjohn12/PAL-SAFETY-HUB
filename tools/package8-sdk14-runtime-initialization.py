"""Local-only missing-runtime contract/readback; no executor or IAM mutation.

This explicit initialization path does not weaken the preserving update path.
Passing synthetic input proves neither API acceptance nor build/source access.
"""
import copy
import hashlib
from pathlib import Path
import types


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned(filename, digest):
    path = Path(__file__).with_name(filename)
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == digest, 'DEPENDENCY_PIN')
    module = types.ModuleType(filename)
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


contract = pinned('package8-sdk14-update-contract.py',
                  '58ce4f4b54d65ca66cb56f0d0d97b44a5ce963b163e34a84df420eef497ffdd0')
postcheck = pinned('package8-sdk14-update-postcheck.py',
                   '312a014e7ac7ff33334ce7f2343be58bf6af36df7cfe934c72341b78e5a23d2c')
upload = pinned('package8-sdk14-upload-check.py', contract.UPLOAD_CHECK_SHA)
SETTINGS = {
    'serviceAccountEmail': contract.RUNTIME,
    'availableMemory': '256Mi', 'availableCpu': '1',
    'timeoutSeconds': 30, 'minInstanceCount': 0,
    'maxInstanceCount': 1, 'maxInstanceRequestConcurrency': 1,
    'ingressSettings': 'ALLOW_ALL',
}
MASK = contract.MASK + tuple('serviceConfig.' + k for k in SETTINGS) + (
    'serviceConfig.environmentVariables',)
# These output fields may be retained, never supplied in the request.
OUTPUT_FIELDS = {'service', 'uri', 'revision', 'allTrafficOnLatestRevision'}


def same(a, b):
    """No bool/int, null/absent or coercion equivalence."""
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return set(a) == set(b) and all(same(a[k], b[k]) for k in a)
    if type(a) is list:
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    return a == b


def desired_service(name, config):
    return {**SETTINGS, 'environmentVariables': {
        'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT': contract.RUNTIME,
        'PAL_EMPLOYEE_LINK_ACTIVATION_MODE': 'disabled',
        'FIREBASE_CONFIG': config, 'GCLOUD_PROJECT': contract.PROJECT,
        'FUNCTION_TARGET': name, 'LOG_EXECUTION_ID': 'true',
    }}


def validate_prior_service(before, desired):
    require(type(before) is dict, 'PRIOR_SCHEMA')
    service = before.get('serviceConfig', {})
    require(type(service) is dict, 'PRIOR_SERVICE_SCHEMA')
    allowed = set(desired) | OUTPUT_FIELDS | {'secretEnvironmentVariables', 'secretVolumes'}
    # Unknown network/mount/identity overrides need review, not silent retention.
    require(set(service) <= allowed, 'UNREVIEWED_SERVICE_FIELD')
    for key in SETTINGS:
        require(key not in service or same(service[key], desired[key]), 'PRIOR_RUNTIME_CONFLICT')
    env = service.get('environmentVariables', {})
    require(type(env) is dict and set(env) <= set(desired['environmentVariables']), 'PRIOR_ENV_SCHEMA')
    require(all(same(value, desired['environmentVariables'][key]) for key, value in env.items()),
            'PRIOR_ENV_CONFLICT')
    for key in ('secretEnvironmentVariables', 'secretVolumes'):
        require(key not in service or same(service[key], []), 'PRIOR_SECRET')
    require('eventTrigger' not in before or same(before['eventTrigger'], {}), 'PRIOR_TRIGGER')
    missing = [key for key in SETTINGS if key not in service]
    missing += ['environmentVariables.' + key for key in desired['environmentVariables'] if key not in env]
    require(missing, 'INITIALIZATION_NOT_NEEDED')
    return service, missing


def verify_initialization(before, body, mask, expected_source, payload,
                          firebase_config_json, expected_config_sha256):
    """Validate explicit fixed leaves; preserve all fields outside the mask.

Configuration origin and storage generation must be established independently.
Ingress ALLOW_ALL does not grant invoker access or bypass callable authentication.
"""
    require(type(before) is dict and type(body) is dict, 'SCHEMA')
    require(type(mask) is str and mask.split(',') == list(MASK), 'INITIALIZATION_MASK')
    require(set(body) == {'name', 'buildConfig', 'serviceConfig', 'labels'}, 'INITIALIZATION_BODY')
    name = before.get('name')
    require(type(name) is str and name in {
        f'projects/{contract.PROJECT}/locations/{contract.REGION}/functions/{n}' for n in contract.NAMES}, 'IDENTITY')
    # Validate frozen bytes/config pin BEFORE treating configuration as expected.
    content = upload.verify_endpoint_hash(payload, firebase_config_json, expected_config_sha256)
    desired = desired_service(name.rsplit('/', 1)[1], firebase_config_json)
    require(same(body['serviceConfig'], desired), 'INITIALIZATION_DELTA')
    service, missing = validate_prior_service(before, desired)
    initialized = copy.deepcopy(before)
    initialized['serviceConfig'] = {**copy.deepcopy(service), **copy.deepcopy(desired)}
    build_body = {k: copy.deepcopy(v) for k, v in body.items() if k != 'serviceConfig'}
    # Reuse preserving checks only AFTER proving every explicit new runtime field.
    checked = contract.verify_content_bound_contract(
        initialized, build_body, ','.join(contract.MASK), expected_source,
        payload, firebase_config_json, expected_config_sha256)
    return {**checked, 'status': 'LOCAL_RUNTIME_INITIALIZATION_PASS',
            'initializedFields': missing, 'content': content,
            'iamVerified': False, 'deploymentAuthorized': False}


def verify_initialized_configuration(request, after, run, policy, started, completed,
                                     approved_transport):
    """Actual readback must satisfy request + historical healthy-Run checks.

The baseline below is a locally simulated explicit delta, NOT an observed prior
configuration. No freshness, permissions, image/build attestation is inferred.
"""
    require(type(request) is dict, 'REQUEST_SCHEMA')
    result = verify_initialization(**request)
    baseline = copy.deepcopy(request['before'])
    desired = request['body']['serviceConfig']
    baseline['serviceConfig'] = {**baseline.get('serviceConfig', {}), **copy.deepcopy(desired)}
    require(type(after) is dict and type(after.get('serviceConfig')) is dict, 'AFTER_SCHEMA')
    for key, expected in desired.items():
        actual = after['serviceConfig'].get(key, 0 if key == 'minInstanceCount' else None)
        require(same(actual, expected), 'RUNTIME_READBACK')
    require('eventTrigger' not in after or same(after['eventTrigger'], {}), 'AFTER_TRIGGER')
    service = after['serviceConfig']
    require(set(service) <= set(desired) | OUTPUT_FIELDS | {'secretEnvironmentVariables', 'secretVolumes'},
            'UNREVIEWED_AFTER_SERVICE_FIELD')
    for key in ('secretEnvironmentVariables', 'secretVolumes'):
        require(key not in service or same(service[key], []), 'AFTER_SECRET')
    name = baseline['name'].rsplit('/', 1)[1]
    checked = postcheck.verify_updated_configuration(
        name, baseline, after, run, policy, request['expected_source'],
        result['content']['cliEndpointHash'], started, completed, approved_transport)
    require(run.get('ingress') == 'INGRESS_TRAFFIC_ALL', 'RUN_INGRESS')
    variables = run['template']['containers'][0]['env']
    require({v['name']: v['value'] for v in variables} == desired['environmentVariables'], 'RUN_ENV_PARITY')
    return {**checked, 'initialization': 'PASS', 'apiCompatibilityVerified': False,
            'buildAttested': False, 'iamVerified': False, 'deploymentAuthorized': False}
