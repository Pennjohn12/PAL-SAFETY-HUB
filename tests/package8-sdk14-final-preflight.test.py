"""Focused offline preflight tests: all commands mocked, no cloud or disk writes."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load('final_preflight', 'tools/package8-sdk14-final-preflight.py')
prior = load('context_fixtures', 'tests/package8-sdk14-build-context.test.py')
c = prior.m


def fixture(label):
    if label == 'BUILD_CANDIDATE':
        return [{'email': m.BUILD_CANDIDATE, 'projectId': m.PROJECT, 'uniqueId': '123', 'disabled': False}]
    if label == 'CANDIDATE_REPOSITORY':
        return [{'name': m.CANDIDATE_REPOSITORY, 'format': 'DOCKER', 'kmsKeyName': 'SENSITIVE'}]
    if label in m.BUCKETS:
        return {'name': m.BUCKETS[label], 'projectNumber': m.NUMBER, 'location': 'US-CENTRAL1',
                'storageClass': 'STANDARD', 'iamConfiguration': {'uniformBucketLevelAccess': {'enabled': True}},
                'labels': {'private': 'SENSITIVE'}}
    if label in ('BUILD_CANDIDATE_IAM', 'CANDIDATE_REPOSITORY_IAM', 'SOURCE_BUCKET_IAM', 'UPLOAD_BUCKET_IAM'):
        return {'bindings': [{'role': 'roles/storage.objectViewer', 'members': ['serviceAccount:' + m.BUILD_CANDIDATE],
                              'condition': {'expression': 'SENSITIVE'}}]}
    if label == 'BUILD_CANDIDATE_KEYS':
        return []
    if label == 'APIS':
        return [{'config': {'name': name, 'title': 'SENSITIVE'}, 'state': 'ENABLED'} for name in m.APIS]
    if label == 'REPOSITORY':
        return {'name': m.REPOSITORY, 'format': 'DOCKER', 'cleanupPolicies': {'SENSITIVE': {'action': 'DELETE'}},
                'cleanupPolicyDryRun': True, 'kmsKeyName': 'SENSITIVE'}
    if label == 'REPOSITORY_IAM':
        return {'bindings': [{'role': 'roles/artifactregistry.writer', 'members': ['serviceAccount:SENSITIVE']}]}
    if label.startswith('AGENT_'):
        return {'email': m.agent_email(label[6:]), 'projectId': m.PROJECT, 'uniqueId': '1234',
                'disabled': False, 'displayName': 'SENSITIVE'}
    return prior.fixture(label)


class FinalPreflightTests(unittest.TestCase):
    def run_main(self, failure=None, malformed=False, session=None, argument=None, provenance=False, absent=()):
        calls = []
        lookup = {tuple(args): label for label, args in m.queries(c)}
        def command(args, cap):
            calls.append(tuple(args))
            self.assertEqual(args[0], m.GCLOUD)
            self.assertIn('--project=' + m.PROJECT, args)
            self.assertIn(cap, (256, 2097152))
            if args[1:3] == ['auth', 'list']:
                return b'WRONG\n' if session == 'ACCOUNT' else (m.ACCOUNT + '\n').encode()
            self.assertIn('--account=' + m.ACCOUNT, args)
            if args[1:3] == ['config', 'list']:
                return json.dumps({'auth': {'impersonate_service_account': 'SENSITIVE'}} if session == 'CONTEXT' else {}).encode()
            if args[1:3] == ['projects', 'describe']:
                return json.dumps({'projectId': m.PROJECT, 'projectNumber': m.NUMBER,
                                   'lifecycleState': 'WRONG' if session == 'PROJECT' else 'ACTIVE'}).encode()
            label = lookup[tuple(args)]
            if label == failure:
                if malformed:
                    return b'{SENSITIVE'
                raise RuntimeError('SENSITIVE path/token/email')
            if label in absent:
                return b'[]'
            return json.dumps(fixture(label)).encode()
        output = io.StringIO()
        with patch.object(m, 'load_dependencies', side_effect=RuntimeError('SENSITIVE') if provenance else None,
                          return_value=(c, SimpleNamespace(command=command))), \
                patch.object(m.sys, 'argv', ['checker', argument or '--read-only-final-preflight']), \
                contextlib.redirect_stdout(output):
            code = m.main()
        self.assertNotIn('SENSITIVE', output.getvalue())
        return code, output.getvalue(), calls

    def test_one_closed_batch_no_release_claim_or_retry(self):
        code, output, calls = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 36)
        self.assertEqual(len(set(calls)), 36)
        self.assertEqual(calls[3:], [tuple(args) for _, args in m.queries(c)])
        self.assertEqual(output.count('P8_FINAL_METADATA|'), 33)
        self.assertIn('OBSERVATIONS_COMPLETE', output)
        self.assertIn('INCOMPLETE=PROVISIONING_APPROVAL_EFFECTIVE_AUTHORITY_SOURCE_OBJECT_SCOPE_REPOSITORY_ENCRYPTION_PROTECTED_DETAIL_AND_HISTORY_SOURCE_BUILD_LINKAGE_TRANSPORT_RELEASE', output)
        self.assertIn('P8_PROTECTED_PROJECTION_SHA=' + m.PINS['package8-sdk14-build-context.py'][1], output)
        self.assertNotIn('RELEASE_PASS', output)

    def test_all_command_and_schema_failure_positions_keep_fixed_partial_evidence(self):
        for label, _ in m.queries(c):
            for malformed, phase in ((False, 'COMMAND'), (True, 'SCHEMA')):
                with self.subTest(label=label, phase=phase):
                    code, output, calls = self.run_main(failure=label, malformed=malformed)
                    self.assertEqual(code, 1)
                    skipped = sum(prerequisite == label for prerequisite in m.DEPENDENT_READS.values())
                    self.assertEqual(len(calls), 36 - skipped)
                    self.assertEqual(output.count('P8_FINAL_METADATA|'), 32 - skipped)
                    self.assertIn('P8_FINAL_PREFLIGHT_FAIL|' + label + '|' + phase, output)
                    self.assertNotIn('OBSERVATIONS_COMPLETE', output)

    def test_exact_candidate_absence_skips_only_dependent_reads_not_unknown_as_absent(self):
        code, output, calls = self.run_main(absent=('BUILD_CANDIDATE', 'CANDIDATE_REPOSITORY'))
        self.assertEqual((code, len(calls)), (0, 33))
        self.assertEqual(output.count('|ABSENT'), 3)
        self.assertEqual(output.count('P8_FINAL_METADATA|'), 30)
        for parent, skipcount in [('BUILD_CANDIDATE', 2), ('CANDIDATE_REPOSITORY', 1)]:
            code, output, calls = self.run_main(failure=parent)
            self.assertEqual(code, 1)
            self.assertEqual(output.count('|UNKNOWN'), skipcount)
            self.assertNotIn('|ABSENT', output)

    def test_candidate_schema_and_exact_bucket_boundaries(self):
        for label in ('BUILD_CANDIDATE', 'CANDIDATE_REPOSITORY'):
            self.assertFalse(m.normalize(c, label, [])[2]['present'])
            self.assertTrue(m.normalize(c, label, fixture(label))[2]['present'])
            for bad in ({}, [{}], fixture(label) * 2):
                with self.subTest(label=label, bad=bad), self.assertRaises(ValueError):
                    m.normalize(c, label, bad)
        for key, value in [('email', c.RUNTIME), ('projectId', 'pal-safety-hub'), ('disabled', 'false')]:
            item = dict(fixture('BUILD_CANDIDATE')[0], **{key: value})
            with self.assertRaises(ValueError): m.normalize(c, 'BUILD_CANDIDATE', [item])
        for label in m.BUCKETS:
            self.assertTrue(m.normalize(c, label, fixture(label))[2]['uniformBucketAccess'])
            for key, value in [('name', 'application-bucket'), ('projectNumber', '1'), ('location', None)]:
                with self.assertRaises(ValueError): m.normalize(c, label, dict(fixture(label), **{key: value}))

    def test_literal_new_command_scopes_and_no_object_reads(self):
        args = dict(m.queries(c))
        self.assertIn('--filter=email=' + m.BUILD_CANDIDATE, args['BUILD_CANDIDATE'])
        self.assertIn('--filter=name=' + m.CANDIDATE_REPOSITORY, args['CANDIDATE_REPOSITORY'])
        for label, bucket in m.BUCKETS.items():
            self.assertIn('gs://' + bucket, args[label]); self.assertIn('--raw', args[label])
            self.assertIn('gs://' + bucket, args[label + '_IAM'])
        for _, command in m.queries(c):
            self.assertNotIn('objects', command)
            self.assertFalse(any(x.startswith('--limit=') for x in command))
        self.assertEqual(m.ROOT.as_posix(), '/home/jvpanettiere/.pal-p8-sdk14-restricted-preflight-66ffca2')

    def test_context_or_provenance_failure_prevents_metadata(self):
        for stage, count in [('ACCOUNT', 1), ('CONTEXT', 2), ('PROJECT', 3)]:
            code, output, calls = self.run_main(session=stage)
            self.assertEqual((code, len(calls)), (1, count))
            self.assertEqual(output, 'P8_FINAL_PREFLIGHT_STOP|' + stage + '\n')
        for kwargs, stage in [({'provenance': True}, 'PROVENANCE'), ({'argument': '--deploy'}, 'ARGUMENT')]:
            code, output, calls = self.run_main(**kwargs)
            self.assertEqual((code, calls), (1, []))
            self.assertEqual(output, 'P8_FINAL_PREFLIGHT_STOP|' + stage + '\n')

    def test_exact_preserved_source_pins_and_baseline_receipt(self):
        for name, (size, digest) in m.PINS.items():
            raw = (ROOT / 'tools' / name).read_bytes()
            self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (size, digest))
        receipt = json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_SDK14_BUILD_CONTEXT_PASS_2026_10_16.json').read_text())
        records = {r['label']: r for r in receipt['records']}
        for label, expected in m.BASELINE.items():
            flags = records[label]['flags']
            self.assertEqual((flags['nonP8Count'], flags['nonP8Sha256']), expected)

    def test_same_projection_comparison_and_changed_protected_resource(self):
        values = prior.fixture('FUNCTIONS_INVENTORY') + [prior.function('assignUserRoleV1')]
        selected, count, flags = c.normalize('FUNCTIONS_INVENTORY', values)
        baseline = (flags['nonP8Count'], flags['nonP8Sha256'])
        with patch.dict(m.BASELINE, {'FUNCTIONS_INVENTORY': baseline}):
            a = m.normalize(c, 'FUNCTIONS_INVENTORY', values)
            self.assertEqual(a[:2], (selected, count))
            self.assertTrue(a[2]['matchesOctober16ProtectedProjection'])
            values[0]['state'] = 'DEPLOYING'
            self.assertTrue(m.normalize(c, 'FUNCTIONS_INVENTORY', values)[2]['matchesOctober16ProtectedProjection'])
            values[-1]['state'] = 'ACTIVE'
            self.assertFalse(m.normalize(c, 'FUNCTIONS_INVENTORY', values)[2]['matchesOctober16ProtectedProjection'])

    def test_api_missing_duplicate_malformed_and_disabled_agent(self):
        values = fixture('APIS')
        self.assertTrue(m.normalize(c, 'APIS', values)[2]['requiredApisEnabled'])
        self.assertFalse(m.normalize(c, 'APIS', values[:-1])[2]['requiredApisEnabled'])
        for bad in [values + values[:1], [{}], [dict(values[0], state='DISABLED')], {}]:
            with self.assertRaises(ValueError):
                m.normalize(c, 'APIS', bad)
        agent = fixture('AGENT_BUILD')
        agent['disabled'] = True
        self.assertFalse(m.normalize(c, 'AGENT_BUILD', agent)[2]['enabled'])
        for key, value in [('email', 'wrong'), ('projectId', 'production'), ('uniqueId', None), ('disabled', 'false')]:
            bad = dict(fixture('AGENT_BUILD'), **{key: value})
            with self.assertRaises(ValueError):
                m.normalize(c, 'AGENT_BUILD', bad)

    def test_repository_policy_is_observation_not_permission_to_change_it(self):
        value = fixture('REPOSITORY'); original = copy.deepcopy(value)
        _, _, flags = m.normalize(c, 'REPOSITORY', value)
        self.assertEqual(flags, {'cleanupPoliciesPresent': True, 'cleanupDryRun': True})
        self.assertEqual(value, original)
        for key, bad in [('name', 'wrong'), ('format', 'NPM'), ('cleanupPolicyDryRun', 'false'), ('cleanupPolicies', [])]:
            with self.assertRaises(ValueError): m.normalize(c, 'REPOSITORY', dict(value, **{key: bad}))
        policy = {'bindings': [{'role': role, 'members': ['serviceAccount:' + m.agent_email(label)]}
                              for label, (_, role) in m.AGENTS.items()]}
        flags = m.normalize(c, 'PROJECT_IAM', policy)[2]
        self.assertTrue(all(flags[label + '_singleExpectedProjectRole'] for label in m.AGENTS))
        policy['bindings'][0]['condition'] = {'expression': 'SENSITIVE'}
        self.assertFalse(m.normalize(c, 'PROJECT_IAM', policy)[2]['FUNCTIONS_singleExpectedProjectRole'])

    def test_readonly_surface_and_no_historical_main(self):
        for _, args in m.queries(c):
            self.assertFalse(set(args) & {'deploy', 'delete', 'create', 'update', 'enable', 'disable',
                                         'generate-service-identity', 'print-access-token', 'set-iam-policy'})
            self.assertFalse(any('production' in x or 'impersonate' in x for x in args))
        source = (ROOT / 'tools/package8-sdk14-final-preflight.py').read_text()
        self.assertNotIn('context.main(', source)
        self.assertNotIn('transport.main(', source)
        self.assertNotIn('active_context_and_token(', source)
        self.assertIn('os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK', source)
        self.assertIn("stat.S_IMODE(before.st_mode) == 0o600", source)

    def test_worker_resource_forms_are_observed_without_risk_acceptance(self):
        for worker in [c.WORKER, *[f'projects/{p}/serviceAccounts/{c.WORKER}' for p in (m.PROJECT, m.NUMBER)]]:
            value = fixture('BUILD_DEFAULT'); value['serviceAccountEmail'] = worker
            selected, _, flags = m.normalize(c, 'BUILD_DEFAULT', value)
            self.assertEqual(selected, value)
            self.assertTrue(flags['existingComputeWorker'])
            self.assertEqual(flags['historicalWorker'], worker == c.WORKER)
            self.assertNotIn('approved', flags)
        value['serviceAccountEmail'] = 'SENSITIVE'
        self.assertFalse(m.normalize(c, 'BUILD_DEFAULT', value)[2]['existingComputeWorker'])


if __name__ == '__main__':
    unittest.main()
