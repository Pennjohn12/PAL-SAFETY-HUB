"""One-shot sequencing for the first disabled update; no CLI/network entry point.

An approved adapter must supply bounded authenticated observations, durable
create-only evidence, and the exclusive claim. This module grants no authority.
Tests exercise this exact flow with synthetic observations, never cloud calls.
"""
import copy
import hashlib
from pathlib import Path
import re
import types


def pinned(filename, sha):
    path = Path(__file__).with_name(filename)
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != sha:
        raise ValueError('FLOW_DEPENDENCY_PIN')
    module = types.ModuleType(filename)
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


plan = pinned('package8-sdk14-first-update-plan.py',
              '10fe98f5c78cdff01274bf3edc23e82d1fd8b67b951048b3ab4c7fcc7d77f678')
context = pinned('package8-sdk14-build-context.py',
                 '2570397bf4dfd37d7becb2e7a5401e26fae6c28df5a764dbe5aca9d3ad648216')
policy = pinned('package8-sdk14-builder-base-access.py',
                'f200c27e4d0de1d0f07b9b4fea6cfd568345af805f2b9aa11dc959d032b040eb')
grants = pinned('package8-sdk14-source-read-grants.py',
                '3186421650637887bd12838dbff2c366dcc0ab01cf79a86b934f4293f99cc5ed')
SOURCE_REVIEW = pinned('package8-sdk14-source-access-review.py',
                       '636a86c2b7838717f7f3e427a9f3a1604f3367fc2b05fec3f25e66457458bdf1')
require = plan.require
POLICY_PINS = {
    'projectPolicy': '55f24e1e1fdd335d9648821bde62aa713e3dc53696fd7a2a602b6d3399e9fc10',
    'repositoryPolicy': '65dee0c1719f868403085f382fa710b0376e36784c102c5c3042c71b80354170',
    'uploadPolicy': '80f0fd9a85793e1797b9bcb4c9e2aa71af7f50927a176410266b8ecaae995fa1',
    'managedPolicy': '78d842d01454ad999b761bad2ec0fe17f75b21d0aa8f5033dd9668b26fb05c69',
}
BASELINES = {
    'FUNCTIONS_INVENTORY': (22, '55c7592c0728d2f4698b57d14f4f79cb305622915f59525a2d64c59e77f66986'),
    'RUN_CENTRAL': (21, '381f3151abcf2249b5ccdd644e31a56ae1c01e8153ce728a3d8bd03c0f354f92'),
    'RUN_EAST': (2, '79d04eb692dd436d46c23544dc31c2e0610a5e535d170a61c57f820fa3a4dbac'),
}
BEFORE_PIN = '3c3ef516f193499dd4c7d6e331c1dc85cfb5830901484f65f31517e82d61b2eb'
SIBLING_PINS = (
    'f723509d68f511ba1103f00d7aecf29fb65430bce8c2ca91c1d768d0a8e45655',
    '5a06db330f0b32e204f55edca390e70ede4e70a7df9f91b123a6fb0d1b278c48',
    'a8e12b73405a239eaf191c5ed1bd55fbd8af806dcac97653af0cc5db4894d849',
    '4c778d701d98df0dd416671e2b87d487ac9ff81cace6055ca1bc58edad074fdf',
    'ebec070bb4a5c10c876bea0ce386654c4f8efe7c5e461e852126eae3e8fe50ca',
    'aa822278703e71bcef0b0d0fb1399242299ec47675f377f4d269224ce34e6200',
)
RUNTIME_PIN = '84096d95b0c750be28433c5c8e041508d00c1990c896c03b09a32ad68cec5bf3'
SNAPSHOT_KEYS = set(BASELINES) | set(POLICY_PINS) | {
    'builder', 'runtime', 'builderKeys', 'runtimeKeys', 'builderPolicy',
    'runtimePolicy', 'repository', 'uploadBucket', 'managedBucket', 'sourceMetadata',
}
MAX_POLLS = 40
POLL_SECONDS = 15
OPERATION_SECONDS = 1200
TOTAL_SECONDS = 2400
OP_PREFIX = f'projects/{plan.PROJECT}/locations/{plan.REGION}/operations/'
SAFE_REASONS = frozenset(('INVALID SNAPSHOT_KEYS SOURCE_GRANT POLICY_DRIFT RUNTIME_DRIFT USER_KEYS '
    'DIRECT_SA_BINDINGS REPOSITORY REPOSITORY_OVERRIDE REPOSITORY_SCANNING PROTECTED_BASELINE '
    'SEVEN_EXISTING_FUNCTIONS SIBLING_DRIFT TARGET_INVENTORY P8_SERVICE_ALREADY_PRESENT FIRST_FUNCTION_DRIFT '
    'OP_SCHEMA OP_SCOPE OP_CHANGED OP_BINDING OP_DONE OP_RESULT OP_ERROR OP_RESPONSE TOTAL_DEADLINE '
    'OPERATION_DEADLINE OPERATION_FAILED READBACK_SCHEMA OPERATION_BUILD PROTECTED_DRIFT FINAL_TARGET_DRIFT '
    'FINAL_SERVICE_ABSENT BEFORE_DRIFT REQUEST_DRIFT EXACT_UPLOADED_ZIP BUILD_SCHEMA BUILD_BINDING BUILD_WORKER '
    'UNEXPECTED_BUILD_AUTHORITY BUILD_WINDOW BUILD_SOURCE_BINDING FUNCTION_PROVENANCE_BINDING '
    'FUNCTION_SOURCE_BINDING MANAGED_METADATA MANAGED_COPY_WINDOW REVISION_IMAGE PRIVATE_POLICY '
    'REVISION_RESOURCE RESOURCE_ID LIVE_REVISION_BINDING REVISION_CONFIG REVISION_CONTAINER_CONFIG').split())


def protected(snapshot, before=None):
    """Validate observed metadata and hash the unchanged scope, not app data.

With before supplied, enforce historical preflight pins and first-service
absence. Without it, still check all unchanged identities/IAM, then compare
the resulting projection with the same run's preflight (including six P8s).
"""
    require(type(snapshot) is dict and set(snapshot) == SNAPSHOT_KEYS, 'SNAPSHOT_KEYS')
    out = {}
    for key, expected in POLICY_PINS.items():
        value = snapshot[key]
        if key in ('uploadPolicy', 'managedPolicy'):
            target = key.removesuffix('Policy')
            value = grants.storage_policy(value, target, policy)
            require(value.get('version') == 3 and grants.binding(target) in value['bindings'], 'SOURCE_GRANT')
        else:
            value = policy.policy(value)
        require(plan.digest(value) == expected, 'POLICY_DRIFT')
        out[key] = plan.digest(value)
    grants.builder_record(snapshot['builder'])
    runtime, _, flags = context.normalize('RUNTIME', snapshot['runtime'])
    require(flags['enabled'] and plan.digest(runtime) == RUNTIME_PIN, 'RUNTIME_DRIFT')
    out['runtime'] = plan.digest(runtime)
    out['builder'] = plan.digest(snapshot['builder'])
    for key in ('builderKeys', 'runtimeKeys'):
        require(type(snapshot[key]) is list and snapshot[key] == [], 'USER_KEYS')
        out[key] = plan.digest(snapshot[key])
    for key in ('builderPolicy', 'runtimePolicy'):
        value = policy.policy(snapshot[key])
        require(value.get('bindings', []) == [], 'DIRECT_SA_BINDINGS')
        out[key] = plan.digest(value)
    for target in ('upload', 'managed'):
        out[target + 'Bucket'] = plan.digest(grants.bucket_record(snapshot[target + 'Bucket'], target))
    out['sourceMetadata'] = plan.digest(SOURCE_REVIEW.object_record(snapshot['sourceMetadata']))
    repo = snapshot['repository']
    require(type(repo) is dict and repo.get('name') == plan.init.contract.REPOSITORY
            and repo.get('format') == 'DOCKER' and repo.get('mode') == 'STANDARD_REPOSITORY', 'REPOSITORY')
    require(not any(repo.get(k) for k in ('kmsKeyName', 'remoteRepositoryConfig',
                'virtualRepositoryConfig', 'cleanupPolicies')), 'REPOSITORY_OVERRIDE')
    scan = repo.get('vulnerabilityScanningConfig', {})
    require(type(scan) is dict and scan.get('enablementConfig', 'ENABLEMENT_CONFIG_UNSPECIFIED')
            in ('ENABLEMENT_CONFIG_UNSPECIFIED', 'INHERITED'), 'REPOSITORY_SCANNING')
    # Repository activity changes size/update metadata; preserve authority/config,
    # not an expected build's byte-size counters or scanner execution status.
    out['repository'] = plan.digest({k: repo.get(k) for k in (
        'name', 'format', 'mode', 'kmsKeyName', 'remoteRepositoryConfig',
        'virtualRepositoryConfig', 'cleanupPolicies', 'labels', 'description')}
        | {'scanningEnablement': scan.get('enablementConfig', 'ENABLEMENT_CONFIG_UNSPECIFIED')})
    for label, (count, sha) in BASELINES.items():
        records, _, flags = context.normalize(label, snapshot[label])
        require((flags['nonP8Count'], flags['nonP8Sha256']) == (count, sha), 'PROTECTED_BASELINE')
        excluded = plan.FUNCTION if label == 'FUNCTIONS_INVENTORY' else plan.FIRST.lower() if label == 'RUN_CENTRAL' else None
        if label == 'FUNCTIONS_INVENTORY':
            require(len(records) == 29 and {r['name'] for r in records if r['name'].rsplit('/', 1)[-1] in context.NAMES}
                    == {f'projects/{plan.PROJECT}/locations/{plan.REGION}/functions/{n}' for n in context.NAMES}, 'SEVEN_EXISTING_FUNCTIONS')
            raw_by_name = {r['name']: r for r in snapshot[label]}
            for name, sha in zip(context.NAMES[1:], SIBLING_PINS, strict=True):
                raw = raw_by_name[f'projects/{plan.PROJECT}/locations/{plan.REGION}/functions/{name}']
                require(plan.digest(context.function_record(raw, name)[0]) == sha, 'SIBLING_DRIFT')
        if before is not None:
            if label == 'FUNCTIONS_INVENTORY':
                selected = [r for r in records if r['name'] == plan.FUNCTION]
                require(len(selected) == 1 and plan.init.same(selected[0], {k: before.get(k) for k in selected[0]}), 'TARGET_INVENTORY')
            elif label == 'RUN_CENTRAL':
                require(all(r['name'] not in {n.lower() for n in context.NAMES} for r in records), 'P8_SERVICE_ALREADY_PRESENT')
        out[label] = plan.digest([r for r in records if r['name'] != excluded])
    if before is not None:
        selected, _ = context.function_record(before, plan.FIRST)
        require(plan.digest(selected) == BEFORE_PIN, 'FIRST_FUNCTION_DRIFT')
    return out


def operation(value, expected_name=None):
    """Reject foreign/polymorphic operation responses before any follow-up GET.

Only a safe projection is retained; API requestResource, status text and stage
messages are never echoed or saved. A failed operation is not retried.
"""
    require(type(value) is dict and set(value) <= {'name', 'metadata', 'done', 'error', 'response'}, 'OP_SCHEMA')
    name = value.get('name')
    require(type(name) is str and name.startswith(OP_PREFIX)
            and re.fullmatch(r'[A-Za-z0-9_-]{1,128}', name[len(OP_PREFIX):]), 'OP_SCOPE')
    require(expected_name is None or name == expected_name, 'OP_CHANGED')
    meta = value.get('metadata')
    require(type(meta) is dict and meta.get('@type') == 'type.googleapis.com/google.cloud.functions.v2.OperationMetadata'
            and meta.get('target') == plan.FUNCTION and meta.get('verb') == 'update'
            and meta.get('apiVersion') == 'v2' and meta.get('cancelRequested', False) is False, 'OP_BINDING')
    done = value.get('done', False)
    require(type(done) is bool, 'OP_DONE')
    require((done and (('error' in value) != ('response' in value)))
            or (not done and 'error' not in value and 'response' not in value), 'OP_RESULT')
    failed = 'error' in value
    result = {'name': name, 'done': done, 'failed': failed}
    if failed:
        error = value['error']
        require(type(error) is dict and type(error.get('code')) is int and 1 <= error['code'] <= 16, 'OP_ERROR')
        result['errorCode'] = error['code']
    elif done:
        response = value['response']
        require(type(response) is dict and response.get('@type') == 'type.googleapis.com/google.cloud.functions.v2.Function'
                and response.get('name') == plan.FUNCTION, 'OP_RESPONSE')
    if meta.get('buildName'):
        result['build'] = plan.resource(meta['buildName'], 'builds')
    return result


class Once:
    """Single-use flow object; persistent exclusive claim belongs to the adapter.

Required adapter methods: claim, snapshot, first_function, save, patch, poll,
collect, monotonic, utc, sleep. Bounded I/O and credential provenance are adapter
obligations. No default adapter exists here and no cloud authority is implied.
"""
    def __init__(self):
        self.used = False

    def run(self, io, payload):
        if self.used:
            return {'status': 'STOP', 'phase': 'ALREADY_USED', 'patchAttempts': 0,
                    'retryAllowed': False, 'liveEvidenceVerified': False}
        self.used = True
        phase, patches, polls, op_name = 'CLAIM', 0, 0, None

        def stage(label):
            nonlocal phase
            phase = label
            elapsed = io.monotonic() - start_clock
            require(type(elapsed) in (int, float) and 0 <= elapsed < TOTAL_SECONDS, 'TOTAL_DEADLINE')

        try:
            start_clock = io.monotonic()
            io.claim({'attemptConsumed': True, 'function': plan.FUNCTION})
            stage('PREFLIGHT')
            before = copy.deepcopy(io.first_function())
            snapshot = copy.deepcopy(io.snapshot())
            preserved = protected(snapshot, before)
            stage('REQUEST')
            request = plan.make_request(before, payload)
            io.save('preflight.json', {'protected': preserved, 'before': before,
                                     'body': request['body'], 'mask': request['mask']})
            stage('FINAL_TARGET')
            plan.verify_fresh_before(request, io.first_function())
            stage('PATCH')
            started = io.utc()
            plan.stamp(started)
            io.save('patch-attempt.json', {'function': plan.FUNCTION,
                    'requestSha256': plan.digest(request['body']), 'started': started})
            # Mark BEFORE the call: disconnect/timeout is ambiguous, not retryable.
            patches = 1
            operation_clock = io.monotonic()
            op = operation(io.patch(copy.deepcopy(request['body']), request['mask']))
            op_name = op['name']
            io.save('operation-000.json', op)
            while not op['done']:
                stage('POLL')
                require(polls < MAX_POLLS and 0 <= io.monotonic() - operation_clock < OPERATION_SECONDS, 'OPERATION_DEADLINE')
                io.sleep(POLL_SECONDS)
                stage('POLL')
                require(0 <= io.monotonic() - operation_clock < OPERATION_SECONDS, 'OPERATION_DEADLINE')
                polls += 1
                op = operation(io.poll(op_name), op_name)
                io.save(f'operation-{polls:03d}.json', op)
            stage('OPERATION_RESULT')
            require(not op['failed'], 'OPERATION_FAILED')
            stage('READBACK')
            observed = io.collect()
            expected = {'after', 'run', 'policy', 'build', 'managed_metadata', 'revision'}
            require(type(observed) is dict and set(observed) == expected, 'READBACK_SCHEMA')
            stage('VERIFY_BUILD')
            completed = io.utc()
            checked = plan.verify_complete(request=request, started=started, completed=completed, **observed)
            if 'build' in op:
                require(checked['build'] == op['build'], 'OPERATION_BUILD')
            stage('PRESERVATION')
            final_snapshot = io.snapshot()
            final = protected(final_snapshot)
            require(plan.init.same(preserved, final), 'PROTECTED_DRIFT')
            target = next(f for f in final_snapshot['FUNCTIONS_INVENTORY'] if f['name'] == plan.FUNCTION)
            require(plan.init.same(context.function_record(target, plan.FIRST)[0],
                                   context.function_record(observed['after'], plan.FIRST)[0]), 'FINAL_TARGET_DRIFT')
            require(sum(s['metadata']['name'] == plan.FIRST.lower() for s in final_snapshot['RUN_CENTRAL']) == 1,
                    'FINAL_SERVICE_ABSENT')
            stage('RECEIPT')
            receipt = {'status': 'FLOW_CHECKS_PASS', 'function': plan.FUNCTION,
                       'operation': op_name, 'patchAttempts': patches, 'polls': polls,
                       'started': started, 'completed': completed, 'protected': final,
                       'checks': checked, 'liveEvidenceVerified': False,
                       'releaseReady': False, 'nextFunctionAuthorized': False,
                       'retryAllowed': False, 'deploymentAuthorized': False}
            io.save('receipt.json', receipt)
            return receipt
        except Exception as error:
            # Never return arbitrary exception text, API body, environment or token.
            # Inability to save failure evidence cannot turn uncertainty into PASS.
            result = {'status': 'STOP', 'phase': phase, 'patchAttempts': patches,
                      'polls': polls, 'operation': op_name, 'retryAllowed': False,
                      'cloudMayStillBeRunning': patches == 1,
                      'liveEvidenceVerified': False, 'releaseReady': False}
            reason = error.args[0] if len(error.args) == 1 and type(error.args[0]) is str else None
            result['reason'] = reason if reason in SAFE_REASONS else 'UNCLASSIFIED'
            try:
                io.save('failure.json', result)
            except Exception:
                result['failureEvidenceSaved'] = False
            else:
                result['failureEvidenceSaved'] = True
            return result
