import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('identity', Path(__file__).resolve().parents[1] / 'tools/package8-build-identity-check.py')
identity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(identity)

class IdentityTests(unittest.TestCase):
    def test_exact_project_identity(self):
        address = '353920863212-compute@developer.gserviceaccount.com'
        self.assertEqual(identity.sa_name('projects/pal-safety-hub-staging/serviceAccounts/' + address), address)
        self.assertEqual(identity.sa_name(None), 'ABSENT')
        for wrong in ['projects/other/serviceAccounts/' + address, '123-compute@developer.gserviceaccount.com', 'secret\nvalue']:
            with self.assertRaises(ValueError): identity.sa_name(wrong)

    def test_projection_excludes_other_members_and_condition_contents(self):
        member = 'serviceAccount:' + identity.AGENTS['BUILD']
        policy = {'bindings': [{'role': 'roles/cloudbuild.serviceAgent', 'members': [member], 'condition': {'expression': 'PRIVATE'}}, {'role': 'roles/owner', 'members': ['user:OTHER_PRIVATE']}]}
        result = '\n'.join(identity.role_records(policy, {'BUILD': member}))
        self.assertNotIn('PRIVATE', result)
        self.assertNotIn('owner', result)
        self.assertIn('roles/cloudbuild.serviceAgent:', result)

    def test_account_stop(self):
        with patch.object(identity, 'run', return_value=b'wrong') as run, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(identity.main(), 1)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(out.getvalue(), 'P8_BUILD_IDENTITY_FAIL|ACCOUNT\n')

    def test_exact_five_read_sequence(self):
        values = [identity.ACCOUNT.encode(), json.dumps({'projectId': identity.PROJECT, 'projectNumber': identity.NUMBER, 'lifecycleState': 'ACTIVE'}).encode(), json.dumps({'name': f'projects/{identity.NUMBER}/locations/us-central1/defaultServiceAccount', 'serviceAccountEmail': f'projects/{identity.PROJECT}/serviceAccounts/{identity.NUMBER}@cloudbuild.gserviceaccount.com'}).encode(), json.dumps({'name': f'projects/{identity.PROJECT}/locations/us-central1/functions/assignUserRoleV1', 'buildConfig': {}, 'serviceConfig': {'environmentVariables': {'PRIVATE': 'SECRET'}}}).encode(), b'{"bindings":[]}']
        with patch.object(identity, 'run', side_effect=values) as run, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(identity.main(), 0)
            self.assertEqual(run.call_count, 5)
            self.assertNotIn('SECRET', out.getvalue())
            self.assertIn('P8_BUILD_IDENTITY_PASS', out.getvalue())
            self.assertEqual(run.call_args_list[2].args[0], ['builds', 'get-default-service-account', '--region=us-central1', '--project=' + identity.PROJECT, '--format=json'])

if __name__ == '__main__': unittest.main()
