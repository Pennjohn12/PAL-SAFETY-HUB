"""Mocked transport and real classifiers. Never runs gcloud or accesses credentials."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod


m = load('scope_reader', 'tools/package8-sdk14-source-scope-review.py')
helper = load('gap', 'tools/package8-sdk14-access-gap.py')
context = load('context', 'tools/package8-sdk14-build-context.py')


def function(name):
    return {'name': 'projects/pal-safety-hub-staging/locations/us-central1/functions/' + name,
            'state': 'FAILED', 'buildConfig': {'source': {'storageSource':
                {'bucket': 'synthetic-p8-sources', 'object': name + '/version/source.zip', 'generation': '123'}}},
            'secret': 'SENSITIVE', 'environmentVariables': {'PRIVATE': 'SENSITIVE'}}


class ScopeTests(unittest.TestCase):
    def execute(self, fault=0, malformed=False):
        calls = []
        def command(args, cap):
            calls.append(args)
            self.assertIn('--project=pal-safety-hub-staging', args)
            if len(calls) == fault:
                if malformed: return b'{"private":"SENSITIVE"'
                raise ValueError('SENSITIVE')
            if len(calls) == 1: return b'jvpanettiere@gmail.com\n'
            self.assertIn('--account=jvpanettiere@gmail.com', args)
            if len(calls) == 2: return b'{}'
            if len(calls) == 3:
                return b'{"projectId":"pal-safety-hub-staging","projectNumber":"353920863212","lifecycleState":"ACTIVE"}'
            if args[1:3] == ['functions', 'describe']: return json.dumps(function(args[3])).encode()
            return b'{"constraint":"constraints/gcp.restrictNonCmekServices","listPolicy":{"allValues":"ALLOW"}}'
        out = io.StringIO()
        with patch.object(m, 'load_dependencies', return_value=(helper, context, SimpleNamespace(command=command))), \
                patch.object(m.sys, 'argv', ['reader', '--read-only-source-scope']), contextlib.redirect_stdout(out):
            result = m.main()
        self.assertNotIn('SENSITIVE', out.getvalue())
        return result, out.getvalue(), calls

    def test_eleven_exact_readonly_calls_and_projection(self):
        code, output, calls = self.execute()
        self.assertEqual(code, 0); self.assertEqual(len(calls), 11)
        self.assertEqual([a[3] for a in calls[3:10]], ['createEmployeeLinkPendingV1', 'approveEmployeeLinkV1',
            'revokeEmployeeLinkV1', 'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1',
            'getMyLinkedEmployeeCenterV2', 'submitLinkedEmployeeFieldFormV2'])
        self.assertEqual(calls[-1], ['/usr/lib/google-cloud-sdk/bin/gcloud', 'resource-manager',
            'org-policies', 'describe', 'gcp.restrictNonCmekServices', '--effective',
            '--project=pal-safety-hub-staging', '--account=jvpanettiere@gmail.com', '--format=json'])
        expected_fields = 'name,state,kmsKeyName,buildConfig.source.storageSource.bucket,buildConfig.source.storageSource.object,buildConfig.source.storageSource.generation,buildConfig.sourceProvenance.resolvedStorageSource.bucket,buildConfig.sourceProvenance.resolvedStorageSource.object,buildConfig.sourceProvenance.resolvedStorageSource.generation'
        for args in calls[3:10]:
            self.assertEqual(args[1:3], ['functions', 'describe'])
            self.assertIn('--gen2', args); self.assertIn('--region=us-central1', args)
            self.assertIn('--format=json(' + expected_fields + ')', args)
        for args in calls:
            self.assertFalse(set(args) & {'deploy', 'set-iam-policy', 'storage', 'iam', 'print-access-token', 'enable'})
        self.assertEqual(output.count('P8_SOURCE_SCOPE_RECORD|'), 8)
        self.assertIn('OBSERVATIONS_COMPLETE', output)

    def test_each_failure_stops_once_without_retry_or_raw_output(self):
        labels = ['ACCOUNT', 'CONTEXT', 'PROJECT'] + ['FUNCTION_' + str(i) + '_COMMAND' for i in range(1, 8)] + ['CMEK_POLICY_COMMAND']
        for i, label in enumerate(labels, 1):
            for malformed in (False, True):
                code, output, calls = self.execute(i, malformed)
                self.assertEqual(code, 1); self.assertEqual(len(calls), i)
                expected = label.replace('_COMMAND', '_SCHEMA') if malformed else label
                self.assertIn('P8_SOURCE_SCOPE_STOP|' + expected, output)
                self.assertNotIn('OBSERVATIONS_COMPLETE', output)

    def test_source_absence_unresolved_generation_and_bad_names(self):
        self.assertEqual(m.source({}), {'status': 'ABSENT'})
        good = {'bucket': 'synthetic-p8-sources', 'object': 'a/version/source.zip', 'generation': '123'}
        for generation in (None, '0'):
            self.assertFalse(m.source({**good, 'generation': generation})['generationResolved'])
        for key, value in (('object', '../x'), ('object', 'x?token=secret'), ('bucket', 'gs://x'),
                           ('generation', 123), ('generation', '00'), ('sourceUploadUrl', 'SENSITIVE')):
            with self.assertRaises(ValueError): m.source({**good, key: value})
        with self.assertRaises(ValueError): m.source(None)

    def test_identity_drift_and_sensitive_fields(self):
        good = function(m.NAMES[0])
        self.assertNotIn('SENSITIVE', json.dumps(m.function_record(good, m.NAMES[0])))
        for key, value in (('state', 'ACTIVE'), ('name', good['name'].replace('staging', 'production')), ('buildConfig', None)):
            with self.assertRaises(ValueError): m.function_record({**good, key: value}, m.NAMES[0])
        self.assertFalse(m.function_record(good, m.NAMES[0])['futureSourceScopeVerified'])

    def test_effective_list_policy_shapes_do_not_claim_api_acceptance(self):
        base = {'constraint': 'constraints/gcp.restrictNonCmekServices'}
        for policy in ({}, {'allValues': 'ALLOW'}, {'allValues': 'DENY'},
                       {'deniedValues': ['artifactregistry.googleapis.com']},
                       {'allowedValues': ['artifactregistry.googleapis.com']}):
            record = m.encryption_record({**base, 'listPolicy': policy})
            self.assertTrue(record['interpretationRequired'])
            self.assertFalse(record['repositoryCompatibilityVerified'])
        for policy in ({'allowedValues': ['SENSITIVE']}, {'allowedValues': ['run.googleapis.com'] * 2},
                       {'inheritFromParent': True}, {'allValues': 'UNKNOWN'},
                       {'allValues': 'ALLOW', 'deniedValues': ['run.googleapis.com']}):
            with self.assertRaises(ValueError): m.encryption_record({**base, 'listPolicy': policy})
        with self.assertRaises(ValueError): m.encryption_record({})

    def test_preserved_helper_pin_and_unwired_readonly_surface(self):
        raw = (ROOT / 'tools/package8-sdk14-agent-role-review.py').read_bytes()
        self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (m.HELPER_SIZE, m.HELPER_SHA))
        text = (ROOT / 'tools/package8-sdk14-source-scope-review.py').read_text()
        for forbidden in ('os.O_CREAT', 'unlink(', 'subprocess', 'generateUploadUrl', 'urlopen', 'requests.'):
            self.assertNotIn(forbidden, text)
        self.assertIn('os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK', text)


if __name__ == '__main__': unittest.main()
