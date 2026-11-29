"""Offline: real classifiers with mocked command transport; no credentials."""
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
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m = load('role_review', 'tools/package8-sdk14-agent-role-review.py')
helper = load('gap', 'tools/package8-sdk14-access-gap.py')
context = load('context', 'tools/package8-sdk14-build-context.py')

# Independent documented CLI contract, not derived from queries() or its constants.
EXPECTED_COMMANDS = [
    ['/usr/lib/google-cloud-sdk/bin/gcloud', 'auth', 'list', '--filter=status:ACTIVE',
     '--format=value(account)', '--project=pal-safety-hub-staging'],
    ['/usr/lib/google-cloud-sdk/bin/gcloud', 'config', 'list',
     '--project=pal-safety-hub-staging', '--account=jvpanettiere@gmail.com', '--format=json'],
    ['/usr/lib/google-cloud-sdk/bin/gcloud', 'projects', 'describe', 'pal-safety-hub-staging',
     '--project=pal-safety-hub-staging', '--account=jvpanettiere@gmail.com', '--format=json'],
    ['/usr/lib/google-cloud-sdk/bin/gcloud', 'iam', 'roles', 'describe',
     'roles/cloudfunctions.standardServiceAgent', '--billing-project=pal-safety-hub-staging',
     '--account=jvpanettiere@gmail.com', '--format=json'],
    ['/usr/lib/google-cloud-sdk/bin/gcloud', 'iam', 'roles', 'describe',
     'roles/cloudfunctions.serviceAgent', '--billing-project=pal-safety-hub-staging',
     '--account=jvpanettiere@gmail.com', '--format=json'],
]


def role(name):
    return {'name': name, 'stage': 'GA', 'includedPermissions': list(m.CHECKS),
            'title': 'SENSITIVE private title', 'description': 'SENSITIVE raw text'}


class RoleReviewTests(unittest.TestCase):
    def execute(self, fault=None, malformed=False, argument=False, provenance=False):
        calls = []
        def command(args, cap):
            calls.append(args)
            self.assertEqual(args, EXPECTED_COMMANDS[len(calls) - 1])
            self.assertIn(cap, (256, 2097152))
            if len(calls) == fault:
                if malformed: return b'{"secret":"SENSITIVE"'
                raise ValueError('SENSITIVE raw failure')
            if args[1:3] == ['auth', 'list']: return (m.ACCOUNT + '\n').encode()
            self.assertIn('--account=' + m.ACCOUNT, args)
            if args[1:3] == ['config', 'list']: return b'{}'
            if args[1:3] == ['projects', 'describe']:
                return json.dumps({'projectId': m.PROJECT, 'projectNumber': m.NUMBER, 'lifecycleState': 'ACTIVE'}).encode()
            self.assertIn(args, m.queries())
            return json.dumps(role(args[4])).encode()
        out = io.StringIO()
        with patch.object(m, 'load_dependencies', side_effect=ValueError('SENSITIVE') if provenance else None,
                          return_value=(helper, context, SimpleNamespace(command=command))), \
                patch.object(m.sys, 'argv', ['checker', 'wrong' if argument else '--read-only-agent-roles']), \
                contextlib.redirect_stdout(out):
            result = m.main()
        self.assertNotIn('SENSITIVE', out.getvalue())
        return result, out.getvalue(), calls

    def test_exact_five_calls_and_no_inventory_mutation_or_raw_output(self):
        code, output, calls = self.execute()
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 5)
        self.assertEqual(calls, EXPECTED_COMMANDS)
        self.assertEqual(len({tuple(args) for args in calls}), 5)
        self.assertEqual(output.count('P8_AGENT_ROLES_RECORD|'), 2)
        self.assertIn('OBSERVATIONS_COMPLETE', output)
        self.assertIn('"samePermissions":true', output)
        self.assertIn('"releaseReady":false', output)
        for forbidden in ('get-iam-policy', 'set-iam-policy', 'add-iam-policy-binding', 'deploy', 'storage', 'functions', 'print-access-token'):
            self.assertFalse(any(forbidden in args for args in calls))

    def test_global_role_scope_and_fresh_create_only_destination(self):
        self.assertEqual(m.queries(), EXPECTED_COMMANDS[3:])
        for args in m.queries():
            self.assertFalse(any(a == '--project' or a.startswith('--project=')
                                 or a == '--organization' or a.startswith('--organization=')
                                 for a in args))
            self.assertIn('--billing-project=pal-safety-hub-staging', args)
        self.assertEqual(str(m.ROOT).replace('\\', '/'),
                         '/home/jvpanettiere/.pal-p8-sdk14-global-role-review-9245a68')
        self.assertEqual(str(m.HELPER).replace('\\', '/'),
                         '/home/jvpanettiere/.pal-p8-sdk14-access-gap-40291c9/package8-sdk14-access-gap.py')
        # Golden vectors must reject the consumed command's custom-parent flag.
        wrong = copy.deepcopy(EXPECTED_COMMANDS[3:])
        wrong[0][5] = '--project=pal-safety-hub-staging'
        self.assertNotEqual(m.queries(), wrong)

    def test_every_failure_stops_once_with_fixed_phase_no_retry(self):
        labels = ('ACCOUNT', 'CONTEXT', 'PROJECT', 'ROLE_1_COMMAND', 'ROLE_2_COMMAND')
        for index, label in enumerate(labels, 1):
            for malformed in (False, True):
                code, output, calls = self.execute(index, malformed)
                expected = label.replace('_COMMAND', '_SCHEMA') if malformed else label
                self.assertEqual(code, 1)
                self.assertEqual(len(calls), index)
                self.assertIn('P8_AGENT_ROLES_STOP|' + expected, output)
                self.assertNotIn('OBSERVATIONS_COMPLETE', output)
        for kwargs, label in (({'argument': True}, 'ARGUMENT'), ({'provenance': True}, 'PROVENANCE')):
            code, output, calls = self.execute(**kwargs)
            self.assertEqual((code, calls), (1, []))
            self.assertEqual(output, 'P8_AGENT_ROLES_STOP|' + label + '\n')

    def test_role_schema_duplicates_invalid_fields_and_private_text(self):
        value = role(m.ROLES[0])
        for key, invalid in (('name', m.ROLES[1]), ('stage', 'SENSITIVE'), ('deleted', 'false'),
                             ('includedPermissions', None), ('includedPermissions', []),
                             ('includedPermissions', ['private path']), ('includedPermissions', [None]),
                             ('includedPermissions', [m.CHECKS[0]] * 2)):
            broken = {**copy.deepcopy(value), key: invalid}
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, '^INVALID$'):
                m.role_summary(broken, m.ROLES[0])
        record, permissions = m.role_summary(value, m.ROLES[0])
        self.assertNotIn('SENSITIVE', json.dumps(record))
        self.assertEqual(len(permissions), record['permissionCount'])
        reordered = {**value, 'includedPermissions': list(reversed(value['includedPermissions']))}
        self.assertEqual(m.role_summary(reordered, m.ROLES[0])[0], record)
        for stage in ('DEPRECATED', 'DISABLED'):
            record, _ = m.role_summary({**value, 'stage': stage, 'deleted': True}, m.ROLES[0])
            self.assertEqual(record['stage'], stage)
            self.assertTrue(record['deleted'])
            self.assertFalse(record['effectiveAuthorityVerified'])

    def test_comparison_missing_permissions_is_observation_not_authorization(self):
        one = role(m.ROLES[0]); one['includedPermissions'] = [m.CHECKS[0]]
        record, permissions = m.role_summary(one, m.ROLES[0])
        self.assertTrue(record['checks'][m.CHECKS[0]])
        self.assertFalse(record['checks'][m.CHECKS[1]])
        self.assertFalse(record['releaseReady'])
        self.assertEqual(permissions, {m.CHECKS[0]})

    def test_preserved_transport_pins_and_readonly_source(self):
        raw = (ROOT / 'tools/package8-sdk14-access-gap.py').read_bytes()
        self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (m.HELPER_SIZE, m.HELPER_SHA))
        text = (ROOT / 'tools/package8-sdk14-agent-role-review.py').read_text()
        self.assertIn('os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK', text)
        self.assertNotIn('os.O_CREAT', text)
        self.assertNotIn('unlink(', text)
        self.assertNotIn('subprocess', text)
        with self.assertRaises(ValueError): helper.parse(b'{"a":1,"a":2}')
        with self.assertRaises(ValueError): helper.parse(b'{"a":NaN}')


if __name__ == '__main__': unittest.main()
