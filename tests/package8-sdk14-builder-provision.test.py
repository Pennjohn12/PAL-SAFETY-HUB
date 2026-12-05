"""Focused offline protocol tests; mocks do not credit gcloud/API execution."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch, mock_open

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


m = load('provision', 'tools/package8-sdk14-builder-provision.py')
helper = load('gap', 'tools/package8-sdk14-access-gap.py')
context = load('context', 'tools/package8-sdk14-build-context.py')
POLICY = {'etag': 'synthetic', 'version': 1, 'bindings': [
    {'role': 'roles/viewer', 'members': ['user:synthetic@example.invalid']}]}
SA = {'name': 'projects/' + m.PROJECT + '/serviceAccounts/' + m.BUILDER,
      'email': m.BUILDER, 'projectId': m.PROJECT, 'uniqueId': '123456', 'disabled': False}
REPO = {'name': m.REPOSITORY, 'format': 'DOCKER', 'mode': 'STANDARD_REPOSITORY',
        'vulnerabilityScanningConfig': {'enablementConfig': 'INHERITED'}}


class ProvisionTests(unittest.TestCase):
    def execute(self, fault=0, replacements=None, claim_failure=False):
        values = [(m.ACCOUNT + '\n').encode(), {},
            {'projectId': m.PROJECT, 'projectNumber': m.NUMBER, 'lifecycleState': 'ACTIVE'},
            [{'config': {'name': x}, 'state': 'ENABLED'} for x in
             ('iam.googleapis.com', 'artifactregistry.googleapis.com')],
            [], [], POLICY, b'', SA, [], {}, b'', REPO, {}, POLICY]
        calls = []
        def command(args, cap):
            calls.append(args); position = len(calls)
            if position == fault: raise ValueError('SENSITIVE provider response')
            value = (replacements or {}).get(position, values[position - 1])
            return value if isinstance(value, bytes) else json.dumps(value).encode()
        out = io.StringIO()
        with patch.object(m, 'load_dependencies', return_value=(helper, context, SimpleNamespace(command=command))), \
             patch.object(m, 'claim_once', side_effect=ValueError('SENSITIVE') if claim_failure else None), \
             patch.object(m.sys, 'argv', ['runner', '--create-builder-resources-once']), contextlib.redirect_stdout(out):
            code = m.main()
        self.assertNotIn('SENSITIVE', out.getvalue())
        return code, out.getvalue(), calls

    def test_exact_sequence_two_creates_no_authority_or_deploy_commands(self):
        code, output, calls = self.execute()
        self.assertEqual(code, 0); self.assertEqual(len(calls), 15)
        self.assertEqual([c[1:4] for c in calls if 'create' in c], [
            ['iam', 'service-accounts', 'create'], ['artifacts', 'repositories', 'create']])
        self.assertEqual(calls[7][4], m.BUILDER_ID)
        self.assertEqual(calls[11][4], m.REPO_ID)
        self.assertIn('--mode=standard-repository', calls[11])
        self.assertIn('--repository-format=docker', calls[11])
        for i, args in enumerate(calls):
            self.assertIn('--project=' + m.PROJECT, args)
            if i: self.assertIn('--account=' + m.ACCOUNT, args)
            self.assertFalse(set(args) & {'enable', 'add-iam-policy-binding', 'set-iam-policy',
                'update', 'delete', 'deploy', 'submit', 'cp', 'cat', 'print-access-token'})
            for arg in args:
                self.assertFalse(arg.startswith(('--quiet', '--async', '--impersonate',
                    '--kms-key', '--disable-vulnerability-scanning', '--cleanup-policy', '--remote-')))
        result = json.loads(output.split('P8_BUILDER_RECORD|')[1].splitlines()[0])
        self.assertEqual(result['userManagedKeys'], 0)
        for key in ('effectiveAccessVerified', 'buildReady', 'deploymentPerformed'):
            self.assertIs(result[key], False)
        self.assertIn('RESOURCES_COMPLETE', output)

    def test_each_of_fifteen_failures_stops_without_retry_or_next_mutation(self):
        phases = ['ACCOUNT', 'CONTEXT', 'PROJECT', 'APIS', 'ABSENCE', 'ABSENCE',
            'PROJECT_POLICY_BEFORE', 'ACCOUNT_CREATE', 'ACCOUNT_VERIFY', 'ACCOUNT_VERIFY',
            'ACCOUNT_VERIFY', 'REPOSITORY_CREATE', 'REPOSITORY_VERIFY', 'REPOSITORY_VERIFY', 'PROJECT_POLICY_AFTER']
        for position, phase in enumerate(phases, 1):
            with self.subTest(position=position):
                code, output, calls = self.execute(fault=position)
                self.assertEqual(code, 1); self.assertEqual(len(calls), position)
                self.assertIn('STOP|' + phase, output)
                self.assertIn('PRESERVE_NO_RETRY', output)
                self.assertNotIn('RESOURCES_COMPLETE', output)
                expected = int(position >= 8) + int(position >= 12)
                self.assertIn('CREATE_ATTEMPTS|' + str(expected), output)

    def test_preflight_schema_existing_resources_or_stale_grants_block_all_creates(self):
        stale = copy.deepcopy(POLICY)
        stale['bindings'][0]['members'].append('serviceAccount:' + m.BUILDER)
        for position, value in [(1, b'wrong@example.invalid\n'), (2, {'artifacts': {'location': 'other'}}),
            (2, {'auth': {'impersonate_service_account': 'SENSITIVE'}}),
            (3, {'projectId': 'production', 'projectNumber': m.NUMBER, 'lifecycleState': 'ACTIVE'}),
            (4, []), (4, [{'config': {'name': 'iam.googleapis.com'}, 'state': 'DISABLED'}]),
            (5, [SA]), (6, [REPO]), (5, None), (6, {}), (7, stale), (7, {})]:
            with self.subTest(position=position, value=value):
                code, output, calls = self.execute(replacements={position: value})
                self.assertEqual(code, 1); self.assertEqual(len(calls), position)
                self.assertFalse(any('create' in c for c in calls))

    def test_postchecks_reject_wrong_identity_keys_grants_configuration_and_policy_drift(self):
        cases = [(9, {**SA, 'email': 'other'}), (9, {**SA, 'uniqueId': True}),
            (9, {**SA, 'name': 'projects/wrong/serviceAccounts/' + m.BUILDER}),
            (9, {**SA, 'disabled': True}), (10, [{'name': 'unexpected-key'}]),
            (11, POLICY), (13, {**REPO, 'name': 'other'}),
            (13, {**REPO, 'kmsKeyName': 'unexpected'}), (13, {**REPO, 'mode': 'REMOTE_REPOSITORY'}),
            (13, {**REPO, 'cleanupPolicies': {'delete': {}}}),
            (13, {**REPO, 'vulnerabilityScanningConfig': {'enablementConfig': 'DISABLED'}}),
            (14, POLICY), (15, {**POLICY, 'etag': 'concurrent-change'})]
        for position, value in cases:
            with self.subTest(position=position, value=value):
                code, output, calls = self.execute(replacements={position: value})
                self.assertEqual(code, 1); self.assertEqual(len(calls), position)
                self.assertNotIn('RESOURCES_COMPLETE', output)
        code, output, calls = self.execute(replacements={13: {**REPO, 'extra': 'SENSITIVE'}})
        self.assertEqual(code, 0)  # Unselected backend text never reaches output.

    def test_real_claim_uses_exclusive_file_and_blocks_execution_on_failure(self):
        fake = mock_open()
        fake().write.side_effect = lambda b: len(b)
        # Windows lacks this Linux flag; emulate the constant, not a real claim.
        nofollow = getattr(m.os, 'O_NOFOLLOW', 131072)
        with patch.object(m.os, 'O_NOFOLLOW', nofollow, create=True), \
             patch.object(m.os, 'open', return_value=73) as opened, \
             patch.object(m.os, 'fdopen', fake), patch.object(m.os, 'fsync') as synced:
            m.claim_once()
        opened.assert_called_once_with(m.ROOT / 'attempt.claim',
            m.os.O_WRONLY | m.os.O_CREAT | m.os.O_EXCL | nofollow, 0o600)
        synced.assert_called_once()
        code, output, calls = self.execute(claim_failure=True)
        self.assertEqual(code, 1); self.assertEqual(calls, [])
        self.assertIn('STOP|ONE_SHOT_CLAIM', output)

    def test_preserved_helper_pin_and_fixed_no_cleanup_provenance(self):
        raw = (ROOT / 'tools/package8-sdk14-agent-role-review.py').read_bytes()
        self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (m.HELPER_SIZE, m.HELPER_SHA))
        source = (ROOT / 'tools/package8-sdk14-builder-provision.py').read_text()
        for forbidden in ('unlink(', 'rmtree(', 'shell=True', 'active_context_and_token(', 'generateUploadUrl'):
            self.assertNotIn(forbidden, source)


if __name__ == '__main__': unittest.main()
