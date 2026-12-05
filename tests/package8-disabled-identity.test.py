import copy
import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('identity', Path(__file__).resolve().parents[1] / 'tools/package8-create-disabled-identity.py')
identity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(identity)

class IdentityTests(unittest.TestCase):
    def baseline(self):
        return {'version': 1, 'etag': 'before', 'bindings': [{'role': 'roles/owner', 'members': ['user:existing@example.invalid']}]}

    def granted(self):
        value = self.baseline()
        value['etag'] = 'after'
        value['bindings'].append({'role': identity.ROLE, 'members': [identity.MEMBER]})
        return value

    def test_only_exact_logging_delta_accepted(self):
        identity.verify_delta(self.baseline(), self.granted())

    def test_existing_logging_members_preserved(self):
        before = self.baseline()
        before['bindings'].append({'role': identity.ROLE, 'members': ['serviceAccount:existing']})
        after = copy.deepcopy(before)
        after['bindings'][1]['members'].append(identity.MEMBER)
        identity.verify_delta(before, after)

    def test_other_permission_changes_rejected(self):
        for kind in ['extra', 'removed', 'condition', 'data', 'duplicate', 'audit']:
            value = self.granted()
            if kind == 'extra': value['bindings'][0]['members'].append('user:new')
            if kind == 'removed': value['bindings'].pop(0)
            if kind == 'condition': value['bindings'][1]['condition'] = {}
            if kind == 'data': value['bindings'][1]['role'] = 'roles/datastore.user'
            if kind == 'duplicate': value['bindings'][1]['members'].append(identity.MEMBER)
            if kind == 'audit': value['auditConfigs'] = [{'service': 'allServices'}]
            with self.subTest(kind=kind), self.assertRaises(ValueError): identity.verify_delta(self.baseline(), value)

    def test_no_approval_argument_no_command(self):
        with patch.object(identity.sys, 'argv', ['identity']), patch.object(identity, 'command') as command, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(identity.main(), 1)
            command.assert_not_called()

    def test_existing_identity_stops_before_policy_or_mutation(self):
        project = {'projectId': identity.PROJECT, 'projectNumber': '353920863212', 'lifecycleState': 'ACTIVE'}
        with patch.object(identity.sys, 'argv', ['identity', '--approved-create-and-log-only']), patch.object(identity, 'command', return_value=identity.ACCOUNT.encode()), patch.object(identity, 'query', side_effect=[project, [{'email': identity.SA}]]) as query, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(identity.main(), 1)
            self.assertEqual(query.call_count, 2)
            self.assertIn('P8_IAM_STOP|ABSENCE', out.getvalue())

if __name__ == '__main__': unittest.main()
