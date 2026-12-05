"""Pure local request-contract check, NOT an executor or release attestation.

The expected source/hash must be independently established by a future approved
collector. No network, credential, upload, write, CLI, retry or mutation code.
"""
import copy
import hashlib
import json
from pathlib import Path
import re
import types

PROJECT = 'pal-safety-hub-staging'
REGION = 'us-central1'
WORKER = f'projects/{PROJECT}/serviceAccounts/pal-staging-p8-build@{PROJECT}.iam.gserviceaccount.com'
REPOSITORY = f'projects/{PROJECT}/locations/{REGION}/repositories/pal-p8-build-artifacts'
RUNTIME = f'pal-staging-employee-link@{PROJECT}.iam.gserviceaccount.com'
NAMES = ('createEmployeeLinkPendingV1', 'approveEmployeeLinkV1', 'revokeEmployeeLinkV1',
         'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1',
         'getMyLinkedEmployeeCenterV2', 'submitLinkedEmployeeFieldFormV2')
MASK = ('buildConfig.source', 'buildConfig.serviceAccount', 'buildConfig.dockerRepository', 'labels')
HASH_LABEL = 'firebase-functions-hash'
UPLOAD_CHECK_SHA = 'c4ccb2e31b1461a9c2f54c9a5c789c9489db58e3a6c51d50916d11219979d450'


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def verify_contract(before, body, mask, expected_source, expected_hash):
    """Validate narrow request fields; never imply freshness/IAM/API acceptance.

Maps are compared structurally, including Python bool/int distinctions via
explicit types where numeric configuration is allowed. Inputs are not mutated.
"""
    require(type(before) is dict and type(body) is dict, 'SCHEMA')
    require(type(mask) is str and mask.split(',') == list(MASK), 'MASK')
    name = before.get('name')
    require(name in {f'projects/{PROJECT}/locations/{REGION}/functions/{n}' for n in NAMES}, 'IDENTITY')
    require(before.get('state') == 'FAILED' and before.get('environment') == 'GEN_2', 'PRIOR_STATE')
    require(set(body) == {'name', 'buildConfig', 'labels'} and body['name'] == name, 'BODY_FIELDS')
    prior_build = before.get('buildConfig')
    service = before.get('serviceConfig')
    require(type(prior_build) is dict and type(service) is dict, 'PRIOR_SCHEMA')
    require(prior_build.get('runtime') == 'nodejs22' and prior_build.get('entryPoint') == name.rsplit('/', 1)[1], 'RUNTIME')
    require(prior_build.get('environmentVariables') == {'GOOGLE_NODE_RUN_SCRIPTS': ''}, 'BUILD_ENVIRONMENT')
    require(service.get('serviceAccountEmail') == RUNTIME, 'RUNTIME_ACCOUNT')
    require(service.get('availableMemory') == '256Mi' and service.get('availableCpu') == '1', 'RESOURCES')
    for key, value in [('timeoutSeconds', 30), ('maxInstanceCount', 1), ('maxInstanceRequestConcurrency', 1)]:
        require(type(service.get(key)) is int and service[key] == value, 'CAPS')
    require(type(service.get('minInstanceCount', 0)) is int and service.get('minInstanceCount', 0) == 0, 'CAPS')
    env = service.get('environmentVariables')
    require(type(env) is dict and all(type(k) is str and type(v) is str for k, v in env.items()), 'ENVIRONMENT')
    require(env.get('PAL_EMPLOYEE_LINK_ACTIVATION_MODE') == 'disabled'
            and env.get('PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT') == RUNTIME, 'DISABLED')
    require(not before.get('eventTrigger') and not service.get('secretEnvironmentVariables')
            and not service.get('secretVolumes'), 'TRIGGER_OR_SECRET')
    labels = before.get('labels')
    require(type(labels) is dict and all(type(k) is str and type(v) is str for k, v in labels.items()), 'LABELS')
    require(labels.get('firebase-functions-codebase') == 'employee-link-v1'
            and labels.get('deployment-tool') == 'cli-firebase'
            and labels.get('deployment-callable') == 'true'
            and 'deployment-codebase' not in labels, 'OWNERSHIP')
    require(type(expected_hash) is str and re.fullmatch('[0-9a-f]{40}', expected_hash), 'EXPECTED_HASH')
    require(type(expected_source) is dict and set(expected_source) == {'bucket', 'object', 'generation'}, 'EXPECTED_SOURCE')
    require(all(type(v) is str and v and len(v) <= 1024 for v in expected_source.values()), 'EXPECTED_SOURCE')
    require(re.fullmatch('[1-9][0-9]*', expected_source['generation']), 'EXPECTED_SOURCE')
    desired_labels = {**labels, HASH_LABEL: expected_hash}
    require(body['labels'] == desired_labels, 'LABEL_DELTA')
    require(type(body['buildConfig']) is dict and body['buildConfig'] == {
        'source': {'storageSource': expected_source}, 'serviceAccount': WORKER, 'dockerRepository': REPOSITORY,
    }, 'BUILD_DELTA')
    # Simulate ONLY this fixed mask, not a general-purpose PATCH interpreter.
    simulated = copy.deepcopy(before)
    simulated['labels'] = copy.deepcopy(desired_labels)
    simulated['buildConfig'].update(copy.deepcopy(body['buildConfig']))
    return {'status': 'LOCAL_UPDATE_CONTRACT_PASS', 'simulated': simulated,
            'releaseReady': False, 'sourceAttested': False, 'apiCompatibilityVerified': False}


def verify_content_bound_contract(before, body, mask, expected_source, payload,
                                  firebase_config_json, expected_config_sha256):
    """Preferred local gate: recompute the label, never accept it from body.

The collector must still independently establish config origin, environment
parity and the uploaded object/generation. This function neither uploads nor
proves the expected storage location contains the supplied in-memory bytes.
"""
    path = Path(__file__).with_name('package8-sdk14-upload-check.py')
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == UPLOAD_CHECK_SHA, 'UPLOAD_CHECK_PIN')
    checker = types.ModuleType('pinned_upload_check')
    checker.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), checker.__dict__)
    content = checker.verify_endpoint_hash(payload, firebase_config_json, expected_config_sha256)
    result = verify_contract(before, body, mask, expected_source, content['cliEndpointHash'])
    env = before['serviceConfig']['environmentVariables']
    ordered_keys = ('PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT', 'PAL_EMPLOYEE_LINK_ACTIVATION_MODE',
                    'FIREBASE_CONFIG', 'GCLOUD_PROJECT')
    require(set(env) == set(ordered_keys) | {'FUNCTION_TARGET', 'LOG_EXECUTION_ID'}
            and env['FUNCTION_TARGET'] == before['buildConfig']['entryPoint']
            and env['LOG_EXECUTION_ID'] == 'true', 'RUNTIME_ENV_PARITY')
    backend = json.dumps({key: env[key] for key in ordered_keys}, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    require(hashlib.sha256(backend).hexdigest() == content['backendEnvironmentSha256'], 'BACKEND_ENV_PARITY')
    return {**result, 'content': content, 'uploadedGenerationAttested': False}
