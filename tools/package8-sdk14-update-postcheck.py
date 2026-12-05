"""Offline, unwired update-only configuration validation. Never release approval.

Inputs must come from a separately authorized collector. Source provenance,
build success, protected baselines, cost and approval remain separate gates.
No network, subprocess, file write, deletion or rollback implementation.
"""
import copy
import hashlib
from pathlib import Path
import re
import types

HISTORICAL_SHA = '9f2dbfb141459b55978e8ec8a21971bea5ea3d64e08eb52ec7363828535fe666'
source = Path(__file__).with_name('package8-disabled-postcheck.py').read_bytes()
if hashlib.sha256(source).hexdigest() != HISTORICAL_SHA:
    raise ValueError('HISTORICAL_VALIDATOR_CHANGED')
legacy = types.ModuleType('pinned_historical_postcheck')
exec(compile(source, 'pinned_historical_postcheck', 'exec'), legacy.__dict__)
NAMES = legacy.NAMES
# This private module instance reuses historical configuration checks with the
# newly selected worker. Never rewrite the historical checker or normalize an
# observed broad worker into this identity. IAM/build-success remain separate.
BUILD_WORKER = 'pal-staging-p8-build@pal-safety-hub-staging.iam.gserviceaccount.com'
BUILD_REPOSITORY = 'projects/pal-safety-hub-staging/locations/us-central1/repositories/pal-p8-build-artifacts'
legacy.BUILD_WORKER = BUILD_WORKER


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def verify_updated_configuration(name, before, after, run, policy, expected_source,
                                 expected_deployment_hash, started, completed,
                                 approved_transport):
    """Failed existing Function -> disabled healthy config; not source attestation.

Requires a separately established exact upload identity and selected transport.
Does not infer those from the response it is checking. Never mutates inputs.
"""
    require(name in NAMES and isinstance(before, dict) and isinstance(after, dict), 'SCOPE')
    identity = f'projects/{legacy.PROJECT}/locations/{legacy.REGION}/functions/{name}'
    require(before.get('name') == identity and after.get('name') == identity, 'IDENTITY')
    require(before.get('state') == 'FAILED' and before.get('environment') == 'GEN_2', 'PRIOR_STATE')
    start, end = legacy.stamp(started), legacy.stamp(completed)
    require(start <= end and legacy.stamp(before.get('createTime')) <= legacy.stamp(before.get('updateTime')) < start, 'PRIOR_TIME')
    require(after.get('createTime') == before['createTime'], 'REPLACEMENT_NOT_UPDATE')
    require(start <= legacy.stamp(after.get('updateTime')) <= end, 'UPDATE_WINDOW')
    labels = after.get('labels')
    require(isinstance(labels, dict) and labels.get('firebase-functions-codebase') == 'employee-link-v1', 'CODEBASE')
    require('deployment-codebase' not in labels, 'LEGACY_LABEL')
    require(isinstance(expected_deployment_hash, str) and re.fullmatch('[0-9a-f]{40}', expected_deployment_hash), 'EXPECTED_HASH')
    require(labels.get('firebase-functions-hash') == expected_deployment_hash, 'DEPLOYMENT_HASH')
    prior_labels = before.get('labels')
    require(type(prior_labels) is dict and all(type(k) is str and type(v) is str
            for k, v in prior_labels.items()), 'PRIOR_LABEL_SCHEMA')
    require(prior_labels.get('firebase-functions-codebase') == 'employee-link-v1'
            and prior_labels.get('deployment-tool') == 'cli-firebase'
            and prior_labels.get('deployment-callable') == 'true'
            and 'deployment-codebase' not in prior_labels, 'PRIOR_OWNERSHIP')
    require(labels == {**prior_labels, 'firebase-functions-hash': expected_deployment_hash}, 'LABEL_PRESERVATION')
    for section in ('buildConfig', 'serviceConfig'):
        prior_section, next_section = before.get(section), after.get(section)
        require(type(prior_section) is dict and type(next_section) is dict, 'CONFIG_SCHEMA')
        prior_env, next_env = prior_section.get('environmentVariables'), next_section.get('environmentVariables')
        require(type(prior_env) is dict and type(next_env) is dict
                and all(type(k) is str and k and type(v) is str for k, v in prior_env.items())
                and all(type(k) is str and k and type(v) is str for k, v in next_env.items()), 'ENV_SCHEMA')
        require(next_env == prior_env, 'ENV_PRESERVATION')
    require(after['buildConfig']['environmentVariables'] == {'GOOGLE_NODE_RUN_SCRIPTS': ''}, 'BUILD_ENVIRONMENT')
    require(after['buildConfig'].get('dockerRepository') == BUILD_REPOSITORY, 'BUILD_REPOSITORY')
    require(isinstance(expected_source, dict) and set(expected_source) == {'bucket', 'object', 'generation'}, 'EXPECTED_SOURCE')
    require(all(isinstance(v, str) and v for v in expected_source.values()) and re.fullmatch('[1-9][0-9]*', expected_source['generation']), 'EXPECTED_SOURCE')
    require(after.get('buildConfig', {}).get('source', {}).get('storageSource') == expected_source, 'SOURCE_IDENTITY')
    require(after.get('buildConfig', {}).get('build') != before.get('buildConfig', {}).get('build'), 'OLD_BUILD')
    legacy.build_worker(after.get('buildConfig', {}).get('serviceAccount'))
    # Bridge label spelling only after exact actual-label validation. The old
    # source and historical API evidence remain untouched. Only the private
    # validator instance above is configured with the selected worker.
    normalized = copy.deepcopy(after)
    normalized['labels']['deployment-codebase'] = labels['firebase-functions-codebase']
    legacy.verify_run(name, run, normalized)
    # Check the backing service independently: the Function description alone
    # cannot exclude Run-only secret references or executable/mount overrides.
    template = run['template']
    container = template['containers'][0]
    require(not template.get('volumes') and not container.get('volumeMounts'), 'RUN_MOUNTS')
    require(not container.get('command') and not container.get('args'), 'RUN_COMMAND_OVERRIDE')
    variables = container.get('env', [])
    require(all(isinstance(v, dict) and set(v) == {'name', 'value'}
                and isinstance(v['name'], str) and v['name']
                and isinstance(v['value'], str) for v in variables), 'RUN_ENV_SCHEMA')
    require(len({v['name'] for v in variables}) == len(variables), 'RUN_ENV_DUPLICATE')
    revision = run['latestReadyRevision']
    require(re.fullmatch(r'projects/(?:pal-safety-hub-staging|353920863212)/locations/us-central1/revisions/' + re.escape(name.lower()) + r'-[0-9]{5}-[a-z0-9]+', revision), 'REVISION')
    require(start <= legacy.stamp(run.get('createTime')) <= legacy.stamp(run.get('updateTime')) <= end, 'NEW_BACKING_SERVICE_WINDOW')
    require(approved_transport in ('private', 'public'), 'TRANSPORT_DECISION')
    if approved_transport == 'public':
        legacy.verify_invoker(policy)
    else:
        require(isinstance(policy, dict) and policy.get('bindings') == [], 'PRIVATE_TRANSPORT')
    return {'name': name, 'configuration': 'PASS', 'credit': 'CONFIGURATION_ONLY',
            'releaseReady': False, 'deletionAuthorized': False}


def compare_protected_receipts(before, after):
    """Never compare opaque hashes from different schemas or resource scopes."""
    for item in (before, after):
        require(isinstance(item, dict) and set(item) == {'schema', 'scope', 'count', 'sha256'}, 'RECEIPT_SCHEMA')
        require(all(isinstance(item[k], str) and item[k] for k in ('schema', 'scope')), 'RECEIPT_SCHEMA')
        require(type(item['count']) is int and item['count'] >= 0 and isinstance(item['sha256'], str) and re.fullmatch('[0-9a-f]{64}', item['sha256']), 'RECEIPT_SCHEMA')
    if any(before[k] != after[k] for k in ('schema', 'scope')):
        return 'NOT_COMPARABLE'
    return 'MATCH' if all(before[k] == after[k] for k in ('count', 'sha256')) else 'DRIFT'
