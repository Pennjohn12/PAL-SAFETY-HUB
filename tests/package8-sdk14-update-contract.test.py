"""Synthetic offline contract/mutation tests; no vendor or cloud execution."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load('contract', 'tools/package8-sdk14-update-contract.py')
prior = load('fixture', 'tests/package8-sdk14-update-postcheck.test.py')
upload = load('upload_fixture', 'tests/package8-sdk14-upload-check.test.py')


def case(name):
    before = prior.case(name)['before']
    before['labels'] = {'firebase-functions-codebase': 'employee-link-v1',
                        'deployment-tool': 'cli-firebase', 'deployment-callable': 'true',
                        'firebase-functions-hash': 'a' * 40, 'unrelated': 'preserve'}
    before['buildConfig']['environmentVariables'] = {'GOOGLE_NODE_RUN_SCRIPTS': ''}
    before['buildConfig']['sourceToken'] = 'old-output-do-not-submit'
    source = {'bucket': 'synthetic-reviewed', 'object': 'p8/source.zip', 'generation': '23'}
    body = {'name': before['name'], 'buildConfig': {'serviceAccount': m.WORKER,
            'dockerRepository': m.REPOSITORY, 'source': {'storageSource': copy.deepcopy(source)}},
            'labels': {**before['labels'], m.HASH_LABEL: 'b' * 40}}
    return dict(before=before, body=body, mask=','.join(m.MASK), expected_source=source, expected_hash='b' * 40)


class ContractTests(unittest.TestCase):
    def test_bound_entrypoint_recomputes_hash_and_rejects_stale_label_config_source(self):
        for name in m.NAMES:
            c = case(name); c.pop('expected_hash')
            c['payload'] = upload.zipped()
            c['firebase_config_json'] = upload.UploadTests.CONFIG
            c['expected_config_sha256'] = upload.UploadTests.CONFIG_SHA
            c['body']['labels'][m.HASH_LABEL] = 'f8c4c85d3f80d2d1095d822e574dd842c7100906'
            c['before']['serviceConfig']['environmentVariables'].update(
                FIREBASE_CONFIG=c['firebase_config_json'], GCLOUD_PROJECT=m.PROJECT,
                FUNCTION_TARGET=name, LOG_EXECUTION_ID='true')
            original = copy.deepcopy(c)
            r = m.verify_content_bound_contract(**c)
            self.assertEqual(c, original)
            self.assertFalse(r['uploadedGenerationAttested']); self.assertFalse(r['releaseReady'])
            for change in ('label', 'config', 'bytes', 'runtime_env', 'extra_runtime_env', 'target'):
                bad = copy.deepcopy(c)
                if change == 'label': bad['body']['labels'][m.HASH_LABEL] = 'a' * 40
                if change == 'config': bad['expected_config_sha256'] = '0' * 64
                if change == 'bytes': bad['payload'] = b'wrong bytes'
                if change == 'runtime_env': bad['before']['serviceConfig']['environmentVariables']['GCLOUD_PROJECT'] = 'production'
                if change == 'extra_runtime_env': bad['before']['serviceConfig']['environmentVariables']['UNREVIEWED'] = 'x'
                if change == 'target': bad['before']['serviceConfig']['environmentVariables']['FUNCTION_TARGET'] = 'wrong'
                with self.subTest(name=name, change=change), self.assertRaises(ValueError):
                    m.verify_content_bound_contract(**bad)

    def test_seven_names_exact_delta_identity_and_all_other_fields_preserved(self):
        for name in m.NAMES:
            c = case(name); original = copy.deepcopy(c)
            r = m.verify_contract(**c)
            self.assertFalse(r['releaseReady']); self.assertFalse(r['sourceAttested'])
            self.assertFalse(r['apiCompatibilityVerified']); self.assertEqual(c, original)
            expected = copy.deepcopy(c['before'])
            expected['labels'][m.HASH_LABEL] = c['expected_hash']
            expected['buildConfig'].update(c['body']['buildConfig'])
            self.assertEqual(r['simulated'], expected)
            for key in ('serviceConfig', 'createTime', 'name', 'state'):
                self.assertEqual(r['simulated'][key], c['before'][key])
            self.assertNotIn('sourceToken', c['body']['buildConfig'])
            self.assertNotIn('build', c['body']['buildConfig'])

    def test_mask_empty_parent_wildcard_add_remove_duplicate_and_order_rejected(self):
        for mask in ('', '*', 'buildConfig,labels', ','.join(m.MASK[:-1]),
                     ','.join(m.MASK + ('serviceConfig',)), ','.join(m.MASK + ('labels',)),
                     ','.join(reversed(m.MASK)), None):
            c = case(m.NAMES[0]); c['mask'] = mask
            with self.subTest(mask=mask), self.assertRaises(ValueError): m.verify_contract(**c)

    def test_each_forbidden_field_or_changed_binding_rejected(self):
        mutations = [lambda c: c['body'].update(serviceConfig=c['before']['serviceConfig']),
                     lambda c: c['body'].update(createTime='output-only'),
                     lambda c: c['body']['buildConfig'].update(runtime='nodejs22'),
                     lambda c: c['body']['buildConfig'].update(sourceToken='old-token'),
                     lambda c: c['body']['buildConfig'].update(serviceAccount=c['before']['buildConfig']['serviceAccount']),
                     lambda c: c['body']['buildConfig'].update(dockerRepository=m.REPOSITORY.replace('pal-p8-build-artifacts', 'gcf-artifacts')),
                     lambda c: c['body']['buildConfig']['source']['storageSource'].update(generation='24'),
                     lambda c: c['body']['labels'].pop('unrelated'),
                     lambda c: c['body']['labels'].update({'deployment-tool': 'other'}),
                     lambda c: c['body']['labels'].update({'firebase-functions-hash': 'a' * 40}),
                     lambda c: c['body'].update(name=c['body']['name'].replace('-staging', ''))]
        for mutation in mutations:
            c = case(m.NAMES[0]); mutation(c)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError): m.verify_contract(**c)

    def test_prior_drift_and_bad_independent_expectations_rejected(self):
        mutations = [lambda c: c['before'].update(state='ACTIVE'),
                     lambda c: c['before']['labels'].pop('deployment-callable'),
                     lambda c: c['before']['buildConfig'].update(environmentVariables={}),
                     lambda c: c['before']['serviceConfig'].update(maxInstanceCount=True),
                     lambda c: c['before']['serviceConfig'].update(secretVolumes=[{}]),
                     lambda c: c['before']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
                     lambda c: c.update(expected_hash='invalid'),
                     lambda c: c['expected_source'].update(generation='0'),
                     lambda c: c['expected_source'].update(extra='x')]
        for mutation in mutations:
            c = case(m.NAMES[0]); mutation(c)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError): m.verify_contract(**c)


if __name__ == '__main__': unittest.main()
