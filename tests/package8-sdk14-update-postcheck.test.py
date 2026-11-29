"""Synthetic offline tests only; no API responses or release credit."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load('update_check', ROOT / 'tools/package8-sdk14-update-postcheck.py')
fixtures = load('prior_fixtures', ROOT / 'tests/package8-disabled-postcheck.test.py')


def case(name):
    after, run = fixtures.fixture(name)
    before = copy.deepcopy(after)
    before['state'] = 'FAILED'
    before['createTime'] = '2026-09-01T12:00:00Z'
    before['updateTime'] = '2026-09-01T12:01:00Z'
    before['buildConfig']['build'] += '-prior'
    after['buildConfig']['serviceAccount'] = f'projects/{m.legacy.PROJECT}/serviceAccounts/{m.BUILD_WORKER}'
    before['buildConfig']['environmentVariables'] = {'GOOGLE_NODE_RUN_SCRIPTS': ''}
    after['buildConfig']['environmentVariables'] = {'GOOGLE_NODE_RUN_SCRIPTS': ''}
    before['buildConfig']['dockerRepository'] = m.BUILD_REPOSITORY.replace('pal-p8-build-artifacts', 'gcf-artifacts')
    after['buildConfig']['dockerRepository'] = m.BUILD_REPOSITORY
    after['createTime'] = before['createTime']
    before['labels'] = {'firebase-functions-codebase': 'employee-link-v1', 'firebase-functions-hash': 'b' * 40,
                        'deployment-tool': 'cli-firebase', 'deployment-callable': 'true', 'unrelated': 'preserve'}
    after['labels'] = {**before['labels'], 'firebase-functions-hash': 'a' * 40}
    return dict(name=name, before=before, after=after, run=run, policy={'bindings': []},
                expected_source=copy.deepcopy(after['buildConfig']['source']['storageSource']),
                expected_deployment_hash='a' * 40, started='2026-09-12T12:00:00Z',
                completed='2026-09-12T12:04:00Z', approved_transport='private')


class UpdateTests(unittest.TestCase):
    def test_repository_must_be_exact_dedicated_destination(self):
        for repository in (None, '', m.BUILD_REPOSITORY.replace('pal-p8-build-artifacts', 'gcf-artifacts'),
                           m.BUILD_REPOSITORY.replace('-staging', ''),
                           m.BUILD_REPOSITORY.replace('us-central1', 'us-east1')):
            c = case(m.NAMES[0]); c['after']['buildConfig']['dockerRepository'] = repository
            with self.subTest(repository=repository), self.assertRaisesRegex(ValueError, '^BUILD_REPOSITORY$'):
                m.verify_updated_configuration(**c)

    def test_every_prior_label_preserved_except_content_hash(self):
        for key in ('deployment-tool', 'deployment-callable', 'unrelated'):
            for change in ('delete', 'alter'):
                c = case(m.NAMES[0])
                if change == 'delete': c['after']['labels'].pop(key)
                else: c['after']['labels'][key] = 'changed'
                with self.subTest(key=key, change=change), self.assertRaisesRegex(ValueError, '^LABEL_PRESERVATION$'):
                    m.verify_updated_configuration(**c)
        c = case(m.NAMES[0]); c['after']['labels']['extra'] = 'not-approved'
        with self.assertRaisesRegex(ValueError, '^LABEL_PRESERVATION$'): m.verify_updated_configuration(**c)
        c = case(m.NAMES[0]); c['before']['labels'].pop('deployment-tool')
        with self.assertRaisesRegex(ValueError, '^PRIOR_OWNERSHIP$'): m.verify_updated_configuration(**c)

    def test_environment_changes_or_malformed_maps_reject(self):
        for section in ('buildConfig', 'serviceConfig'):
            for change in ('added', 'removed', 'altered', 'null', 'nonstring'):
                c = case(m.NAMES[0]); env = c['after'][section]['environmentVariables']
                if change == 'added': env['UNREVIEWED'] = 'x'
                elif change == 'removed': env.pop(next(iter(env)))
                elif change == 'altered': env[next(iter(env))] = 'changed'
                elif change == 'null': c['after'][section]['environmentVariables'] = None
                else: env[next(iter(env))] = True
                with self.subTest(section=section, change=change), self.assertRaises(ValueError):
                    m.verify_updated_configuration(**c)
        c = case(m.NAMES[0])
        for item in ('before', 'after'): c[item]['buildConfig']['environmentVariables'] = {'UNREVIEWED': ''}
        with self.assertRaisesRegex(ValueError, '^BUILD_ENVIRONMENT$'): m.verify_updated_configuration(**c)

    def test_dedicated_worker_only_no_default_runtime_or_cross_project_fallback(self):
        import re
        account_id = m.BUILD_WORKER.split('@', 1)[0]
        self.assertTrue(6 <= len(account_id) <= 30)
        self.assertIsNotNone(re.fullmatch(r'[a-z][-a-z0-9]*[a-z0-9]', account_id))
        for project in (m.legacy.PROJECT, m.legacy.NUMBER):
            c = case(m.NAMES[0])
            c['after']['buildConfig']['serviceAccount'] = f'projects/{project}/serviceAccounts/{m.BUILD_WORKER}'
            self.assertEqual(m.verify_updated_configuration(**c)['credit'], 'CONFIGURATION_ONLY')
        for value in (None, '', m.BUILD_WORKER,
                      f'projects/{m.legacy.PROJECT}/serviceAccounts/353920863212-compute@developer.gserviceaccount.com',
                      f'projects/{m.legacy.PROJECT}/serviceAccounts/353920863212@cloudbuild.gserviceaccount.com',
                      f'projects/{m.legacy.PROJECT}/serviceAccounts/{m.legacy.RUNTIME}',
                      f'projects/-/serviceAccounts/{m.BUILD_WORKER}',
                      f'projects/{m.legacy.PROJECT}/serviceAccounts/pal-staging-employee-link-build@{m.legacy.PROJECT}.iam.gserviceaccount.com',
                      f'projects/pal-safety-hub/serviceAccounts/{m.BUILD_WORKER}'):
            c = case(m.NAMES[0]); c['after']['buildConfig']['serviceAccount'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                m.verify_updated_configuration(**c)

    def test_historical_validator_remains_separate_and_source_unchanged(self):
        import hashlib
        self.assertEqual(hashlib.sha256((ROOT / 'tools/package8-disabled-postcheck.py').read_bytes()).hexdigest(), m.HISTORICAL_SHA)
        self.assertEqual(fixtures.m.BUILD_WORKER, '353920863212-compute@developer.gserviceaccount.com')
        old, _ = fixtures.fixture(m.NAMES[0])
        fixtures.m.verify_function(m.NAMES[0], old)
        self.assertEqual(m.legacy.BUILD_WORKER, m.BUILD_WORKER)

    def test_all_seven_keep_prior_identity_and_never_release_or_delete(self):
        for name in m.NAMES:
            c = case(name); original = copy.deepcopy(c)
            result = m.verify_updated_configuration(**c)
            self.assertEqual(result['configuration'], 'PASS')
            self.assertFalse(result['releaseReady']); self.assertFalse(result['deletionAuthorized'])
            self.assertEqual(c, original)

    def test_replacement_stale_build_wrong_source_label_and_hash_denied(self):
        edits = [lambda c: c['before'].update(state='ACTIVE'),
                 lambda c: c['after'].update(createTime='2026-09-12T12:01:00Z'),
                 lambda c: c['after'].update(updateTime=c['before']['updateTime']),
                 lambda c: c['after']['buildConfig'].update(build=c['before']['buildConfig']['build']),
                 lambda c: c['after']['buildConfig']['source']['storageSource'].update(generation='2'),
                 lambda c: c['after']['labels'].update({'deployment-codebase': 'employee-link-v1'}),
                 lambda c: c['after']['labels'].pop('firebase-functions-codebase'),
                 lambda c: c['after']['labels'].update({'firebase-functions-hash': 'b' * 40}),
                 lambda c: c.update(expected_source={}),
                 lambda c: c.update(expected_deployment_hash=''),
                 lambda c: c['after'].update(name=c['after']['name'].lower())]
        for edit in edits:
            c=case(m.NAMES[0]); edit(c)
            with self.subTest(edit=edit), self.assertRaises(ValueError): m.verify_updated_configuration(**c)

    def test_runtime_and_backing_service_fail_closed(self):
        edits = [lambda c: c['after'].update(state='FAILED'),
                 lambda c: c['after']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
                 lambda c: c['after']['serviceConfig'].update(maxInstanceCount=2),
                 lambda c: c['run'].update(invokerIamDisabled=True),
                 lambda c: c['run'].update(trafficStatuses=[]),
                 lambda c: c['run'].update(observedGeneration='2'),
                 lambda c: c['run'].update(createTime='2026-08-01T00:00:00Z'),
                 lambda c: c['run']['template'].update(serviceAccount='other')]
        for edit in edits:
            c=case(m.NAMES[0]); edit(c)
            with self.subTest(edit=edit), self.assertRaises(ValueError): m.verify_updated_configuration(**c)

    def test_transport_must_be_explicit_and_policy_exact(self):
        c=case(m.NAMES[0]); c['policy']={'bindings':[{'role':'roles/run.invoker','members':['allUsers']}]}
        with self.assertRaises(ValueError): m.verify_updated_configuration(**c)
        c['approved_transport']='public'
        self.assertEqual(m.verify_updated_configuration(**c)['credit'], 'CONFIGURATION_ONLY')
        c['policy']['bindings'][0]['condition']={'expression':'true'}
        with self.assertRaises(ValueError): m.verify_updated_configuration(**c)
        c=case(m.NAMES[0]); c['approved_transport']=None
        with self.assertRaises(ValueError): m.verify_updated_configuration(**c)

    def test_run_only_secrets_mounts_and_entry_overrides_denied(self):
        edits = [lambda t, c: t.update(volumes=[{'name': 'unreviewed'}]),
                 lambda t, c: c.update(volumeMounts=[{'name': 'unreviewed'}]),
                 lambda t, c: c.update(command=['unreviewed']),
                 lambda t, c: c.update(args=['unreviewed']),
                 lambda t, c: c['env'].append({'name': 'OTHER', 'valueSource': {'secretKeyRef': {}}}),
                 lambda t, c: c['env'].append({'name': 'OTHER', 'value': 'x', 'valueSource': {}}),
                 lambda t, c: c['env'].append({'name': 'OTHER', 'value': None}),
                 lambda t, c: c['env'].append({'name': '', 'value': 'x'}),
                 lambda t, c: c['env'].append(None),
                 lambda t, c: c['env'].extend([{'name': 'OTHER', 'value': 'x'}] * 2)]
        for edit in edits:
            c = case(m.NAMES[0]); t = c['run']['template']; edit(t, t['containers'][0])
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                m.verify_updated_configuration(**c)

    def test_plain_platform_environment_and_empty_override_lists_allowed(self):
        c = case(m.NAMES[0]); t = c['run']['template']; container = t['containers'][0]
        t['volumes'] = []
        container.update(volumeMounts=[], command=[], args=[])
        container['env'].append({'name': 'FUNCTION_TARGET', 'value': c['name']})
        self.assertEqual(m.verify_updated_configuration(**c)['credit'], 'CONFIGURATION_ONLY')

    def test_hashes_require_same_schema_and_scope_not_merely_counts(self):
        a={'schema':'v8-jq-pretty', 'scope':'non-P8-functions','count':22,'sha256':'a'*64}
        b={**a, 'schema':'context-compact'}
        self.assertEqual(m.compare_protected_receipts(a,b),'NOT_COMPARABLE')
        self.assertEqual(m.compare_protected_receipts(a,{**a,'scope':'all-functions'}),'NOT_COMPARABLE')
        self.assertEqual(m.compare_protected_receipts(a,{**a,'sha256':'b'*64}),'DRIFT')
        self.assertEqual(m.compare_protected_receipts(a,a),'MATCH')
        for bad in ({**a,'count':True},{**a,'sha256':'bad'},{**a,'extra':True}):
            with self.assertRaises(ValueError):m.compare_protected_receipts(a,bad)


if __name__ == '__main__': unittest.main()
