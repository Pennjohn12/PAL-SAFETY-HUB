"""Synthetic offline initialization tests; no cloud/vendor execution."""
import copy
import importlib.util
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load('initialization', 'tools/package8-sdk14-runtime-initialization.py')
fixtures = load('update_fixture', 'tests/package8-sdk14-update-postcheck.test.py')
uploads = load('upload_fixture', 'tests/package8-sdk14-upload-check.test.py')


def case(name):
    c = fixtures.case(name)
    before = c['before']
    before.pop('serviceConfig')
    config = uploads.UploadTests.CONFIG
    source = c['expected_source']
    payload = uploads.zipped()
    digest = m.upload.verify_endpoint_hash(payload, config, uploads.UploadTests.CONFIG_SHA)['cliEndpointHash']
    service = m.desired_service(name, config)
    body = {'name': before['name'], 'labels': {**before['labels'], m.contract.HASH_LABEL: digest},
            'buildConfig': {'source': {'storageSource': source}, 'serviceAccount': m.contract.WORKER,
                            'dockerRepository': m.contract.REPOSITORY}, 'serviceConfig': service}
    request = dict(before=before, body=body, mask=','.join(m.MASK), expected_source=source,
                   payload=payload, firebase_config_json=config, expected_config_sha256=uploads.UploadTests.CONFIG_SHA)
    after = c['after']
    after['labels'] = copy.deepcopy(body['labels'])
    after['serviceConfig'].update(copy.deepcopy(service))
    run = c['run']
    run['ingress'] = 'INGRESS_TRAFFIC_ALL'
    run['template']['containers'][0]['env'] = [{'name': k, 'value': v} for k, v in service['environmentVariables'].items()]
    return request, {k: c[k] for k in ('after', 'run', 'policy', 'started', 'completed', 'approved_transport')}


class InitializationTests(unittest.TestCase):
    def test_existing_agent_role_is_recovered_from_historical_and_current_evidence(self):
        raw = (ROOT / 'PAL_CONTROL/PACKAGE_8_SDK14_ACCESS_GAP_PASS_2026_10_17.json').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), '342f92348b67129f2114fbb47bb516a7bd14196d29e97f398a4614737d3b6a83')
        receipt = json.loads(raw)
        # Exact candidate comes from preserved September evidence, not guessing
        # or treating an arbitrary additional grant as acceptable authority.
        history = (ROOT / 'PAL_CONTROL/PACKAGE_8_DISABLED_EXECUTION_BOUNDARY.md').read_text(encoding='utf-8')
        self.assertIn('roles/cloudfunctions.standardServiceAgent:NONE', history)
        grants = [{'role': 'roles/cloudfunctions.standardServiceAgent', 'condition': None}]
        digest = hashlib.sha256(json.dumps(grants, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        self.assertEqual(digest, '4ef6a86a40982b3442ccdb394d18071180b1297ee82bbbfec51e6a75619c3ae9')
        observed = receipt['projectIam']['agents']['FUNCTIONS']
        self.assertEqual(digest, observed['bindingsSha256'])
        self.assertEqual(observed['otherBindingCount'], 1)
        self.assertFalse(observed['requiredUnconditionalPresent'])
        self.assertFalse(receipt['projectIam']['releaseReady'])

    def test_old_preserving_contract_still_rejects_missing_runtime(self):
        request, _ = case(m.contract.NAMES[0])
        body = {k: v for k, v in request['body'].items() if k != 'serviceConfig'}
        with self.assertRaises(ValueError):
            m.contract.verify_contract(request['before'], body, ','.join(m.contract.MASK),
                                       request['expected_source'], body['labels'][m.contract.HASH_LABEL])

    def test_all_seven_missing_empty_partial_config_and_preservation(self):
        for name in m.contract.NAMES:
            for form in ('absent', 'empty', 'partial'):
                request, readback = case(name)
                request['before']['unrelatedMetadata'] = {'keep': 'exact'}
                if form == 'empty': request['before']['serviceConfig'] = {}
                if form == 'partial':
                    request['before']['serviceConfig'] = {'availableMemory': '256Mi', 'uri': 'synthetic-output',
                        'environmentVariables': {'PAL_EMPLOYEE_LINK_ACTIVATION_MODE': 'disabled'}}
                original = copy.deepcopy(request)
                result = m.verify_initialization(**request)
                expected = copy.deepcopy(request['before'])
                expected['labels'] = copy.deepcopy(request['body']['labels'])
                expected['buildConfig'].update(copy.deepcopy(request['body']['buildConfig']))
                expected['serviceConfig'] = {**expected.get('serviceConfig', {}), **copy.deepcopy(request['body']['serviceConfig'])}
                self.assertEqual(result['simulated'], expected)
                self.assertEqual(request, original)
                self.assertFalse(result['releaseReady']); self.assertFalse(result['deploymentAuthorized'])
                self.assertTrue(result['initializedFields'])
                self.assertEqual(m.verify_initialized_configuration(request, **readback)['initialization'], 'PASS')

    def test_each_present_runtime_conflict_including_false_zero_and_null(self):
        for key, wanted in m.SETTINGS.items():
            for value in (None, '', True, False, 999, 'different'):
                if m.same(value, wanted): continue
                request, _ = case(m.contract.NAMES[0])
                request['before']['serviceConfig'] = {key: value}
                with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, '^PRIOR_RUNTIME_CONFLICT$'):
                    m.verify_initialization(**request)

    def test_environment_conflicts_unknown_network_secrets_trigger_and_schema(self):
        changes = [lambda b: b.update(serviceConfig=None),
                   lambda b: b.update(serviceConfig={'environmentVariables': None}),
                   lambda b: b.update(serviceConfig={'environmentVariables': {'EXTRA': 'private'}}),
                   lambda b: b.update(serviceConfig={'vpcConnector': 'unreviewed'}),
                   lambda b: b.update(eventTrigger={'eventType': 'unexpected'}),
                   lambda b: b.update(eventTrigger=None)]
        for field in ('secretEnvironmentVariables', 'secretVolumes'):
            for value in (None, {}, [{}]):
                changes.append(lambda b, f=field, v=value: b.update(serviceConfig={f: v}))
        request, _ = case(m.contract.NAMES[0])
        for key in request['body']['serviceConfig']['environmentVariables']:
            changes.append(lambda b, k=key: b.update(serviceConfig={'environmentVariables': {k: 'conflict'}}))
        for change in changes:
            request, _ = case(m.contract.NAMES[0]); change(request['before'])
            with self.subTest(change=change), self.assertRaises(ValueError): m.verify_initialization(**request)

    def test_no_initialization_on_healthy_or_fully_configured_or_foreign_function(self):
        for change in (
            lambda r: r['before'].update(serviceConfig=copy.deepcopy(r['body']['serviceConfig'])),
            lambda r: r['before'].update(state='ACTIVE'),
            lambda r: r['before'].update(name=r['before']['name'].replace('-staging', '')),
            lambda r: r['before']['buildConfig'].update(runtime='nodejs20'),
            lambda r: r['before']['labels'].pop('deployment-callable')):
            request, _ = case(m.contract.NAMES[0]); change(request)
            with self.assertRaises(ValueError): m.verify_initialization(**request)

    def test_mask_and_body_expansions_deletions_and_wrong_types_deny(self):
        for mask in ('*', ','.join(m.contract.MASK), ','.join(m.MASK + ('serviceConfig',)),
                     ','.join(reversed(m.MASK)), ','.join(m.MASK + ('labels',))):
            request, _ = case(m.contract.NAMES[0]); request['mask'] = mask
            with self.assertRaisesRegex(ValueError, '^INITIALIZATION_MASK$'): m.verify_initialization(**request)
        for key in list(m.SETTINGS) + ['environmentVariables']:
            for variant in ('missing', 'wrong'):
                request, _ = case(m.contract.NAMES[0])
                if variant == 'missing': request['body']['serviceConfig'].pop(key)
                else: request['body']['serviceConfig'][key] = True
                with self.subTest(key=key, variant=variant), self.assertRaises(ValueError): m.verify_initialization(**request)
        for change in (lambda r: r['body'].update(createTime='output'),
                       lambda r: r['body']['serviceConfig'].update(uri='output'),
                       lambda r: r['body']['buildConfig'].update(runtime='nodejs22'),
                       lambda r: r['body']['labels'].pop('unrelated'),
                       lambda r: r['body']['buildConfig'].update(serviceAccount='shared')):
            request, _ = case(m.contract.NAMES[0]); change(request)
            with self.assertRaises(ValueError): m.verify_initialization(**request)

    def test_content_config_and_hash_remain_bound(self):
        for change in (lambda r: r.update(payload=b'invalid'),
                       lambda r: r.update(expected_config_sha256='0' * 64),
                       lambda r: r['body']['labels'].update({'firebase-functions-hash': 'a' * 40}),
                       lambda r: r['body']['serviceConfig']['environmentVariables'].update(FIREBASE_CONFIG='{}'),
                       lambda r: r['body']['serviceConfig']['environmentVariables'].update(FUNCTION_TARGET='other')):
            request, _ = case(m.contract.NAMES[0]); change(request)
            with self.assertRaises(ValueError): m.verify_initialization(**request)

    def test_readback_every_setting_and_run_parity_and_existing_safety_checks(self):
        edits = [lambda c: c['after'].update(state='FAILED'),
                 lambda c: c['after'].update(createTime='2026-10-17T00:00:00Z'),
                 lambda c: c['after']['buildConfig'].update(serviceAccount='shared'),
                 lambda c: c['after']['labels'].pop('unrelated'),
                 lambda c: c['run'].update(ingress='INGRESS_TRAFFIC_INTERNAL_ONLY'),
                 lambda c: c['run'].update(invokerIamDisabled=True),
                 lambda c: c['run']['template']['containers'][0]['env'].append({'name': 'EXTRA', 'value': 'x'}),
                 lambda c: c['after']['serviceConfig'].update(secretVolumes=None),
                 lambda c: c['after']['serviceConfig'].update(vpcConnector='unreviewed'),
                 lambda c: c.update(policy={'bindings': [{'role': 'roles/run.invoker', 'members': ['allUsers']}]})]
        for key in m.SETTINGS:
            edits.append(lambda c, k=key: c['after']['serviceConfig'].update({k: True}))
        for edit in edits:
            request, readback = case(m.contract.NAMES[0]); edit(readback)
            with self.subTest(edit=edit), self.assertRaises(ValueError): m.verify_initialized_configuration(request, **readback)

    def test_empty_secret_lists_allowed_omitted_min_zero_allowed_no_false_credit(self):
        request, readback = case(m.contract.NAMES[0])
        request['before']['serviceConfig'] = {'secretVolumes': [], 'secretEnvironmentVariables': []}
        readback['after']['serviceConfig'].pop('minInstanceCount')
        original = copy.deepcopy((request, readback))
        result = m.verify_initialized_configuration(request, **readback)
        self.assertEqual((request, readback), original)
        self.assertEqual(result['credit'], 'CONFIGURATION_ONLY')
        for flag in ('releaseReady', 'deletionAuthorized', 'apiCompatibilityVerified', 'buildAttested',
                     'iamVerified', 'deploymentAuthorized'): self.assertIs(result[flag], False)


if __name__ == '__main__': unittest.main()
