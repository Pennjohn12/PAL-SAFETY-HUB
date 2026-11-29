import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('preflight', Path(__file__).resolve().parents[1] / 'tools/package8-build-resource-preflight.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class PreflightTests(unittest.TestCase):
    def bucket(self):
        return {'name': 'gcf-v2-sources-353920863212-us-central1', 'projectNumber': '353920863212', 'location': 'US-CENTRAL1', 'storageClass': 'STANDARD', 'private': 'never emit'}

    def test_bucket_projection_and_wrong_owner(self):
        self.assertNotIn('private', m.buckets([self.bucket()])[0])
        for delta in ({'projectNumber': '1'}, {'name': 'pal-employee-data'}, {'name': self.bucket()['name'] + '-extra'}, {'location': 'EU'}, {'storageClass': 'COLDLINE'}):
            with self.assertRaises(ValueError):
                m.buckets([{**self.bucket(), **delta}])
        with self.assertRaises(ValueError):
            m.buckets([])

    def test_policy_fingerprint_ignores_etag_and_order_not_grants(self):
        a = {'etag': 'one', 'bindings': [{'role': 'r', 'members': ['b', 'a']}]}
        b = {'etag': 'two', 'bindings': [{'role': 'r', 'members': ['a', 'b']}]}
        self.assertEqual(m.digest(m.policy(a)), m.digest(m.policy(b)))
        b['bindings'][0]['members'].append('c')
        self.assertNotEqual(m.digest(m.policy(a)), m.digest(m.policy(b)))

    def test_exact_read_sequence_and_no_private_output(self):
        responses = [
            {'projectId': m.PROJECT, 'projectNumber': m.NUMBER, 'lifecycleState': 'ACTIVE'}, [],
            {'bindings': [{'role': 'roles/owner', 'members': ['user:private@example.invalid']}]},
            {'name': 'projects/' + m.PROJECT + '/locations/us-central1/repositories/gcf-artifacts', 'format': 'DOCKER', 'vulnerabilityScanningConfig': {'enablementConfig': 'DISABLED'}},
            {'bindings': []}, [self.bucket()]
        ]
        output = io.StringIO()
        with patch.object(m, 'command', return_value=b'jvpanettiere@gmail.com\n'), patch.object(m, 'query', side_effect=responses) as query, contextlib.redirect_stdout(output):
            self.assertEqual(m.main(), 0)
        self.assertEqual([x.args[0][:3] for x in query.call_args_list], [
            ['projects', 'describe', m.PROJECT], ['iam', 'service-accounts', 'list'],
            ['projects', 'get-iam-policy', m.PROJECT], ['artifacts', 'repositories', 'describe'],
            ['artifacts', 'repositories', 'get-iam-policy'], ['storage', 'buckets', 'list']])
        self.assertNotIn('private', output.getvalue())
        self.assertIn('P8_BUILD_RESOURCE_PREFLIGHT_PASS', output.getvalue())
        self.assertIn('--raw', query.call_args_list[-1].args[0])

    def test_unknown_exception_is_not_disclosed(self):
        output = io.StringIO()
        with patch.object(m, 'command', side_effect=ValueError('private credential')), contextlib.redirect_stdout(output):
            self.assertEqual(m.main(), 1)
        self.assertNotIn('private', output.getvalue())
        self.assertIn('REASON=UNCLASSIFIED', output.getvalue())

    def test_wrong_account_stops_all_cloud_reads(self):
        with patch.object(m, 'command', return_value=b'wrong'), patch.object(m, 'query') as query, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(m.main(), 1)
            query.assert_not_called()

if __name__ == '__main__':
    unittest.main()
