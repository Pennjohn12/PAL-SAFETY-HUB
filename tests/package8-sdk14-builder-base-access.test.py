"""Synthetic offline IAM protocol tests; no cloud, CLI or real policy writes."""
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
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod


m = load('base_access', 'tools/package8-sdk14-builder-base-access.py')
prior = load('resource', 'tools/package8-sdk14-builder-provision.py')
helper = load('gap', 'tools/package8-sdk14-access-gap.py')
context = load('context', 'tools/package8-sdk14-build-context.py')
BASE = {'version': 3, 'etag': 'before123=', 'bindings': [
    {'role': 'roles/logging.logWriter', 'members': ['serviceAccount:synthetic@example.invalid']},
    {'role': 'roles/logging.logWriter', 'members': ['user:synthetic@example.invalid'],
     'condition': {'title': 'unchanged', 'expression': 'request.time < timestamp("2030-01-01T00:00:00Z")',
                   'description': 'preserve', 'location': 'synthetic'}},
    {'role': 'roles/cloudfunctions.standardServiceAgent', 'members': ['serviceAccount:platform@example.invalid']}],
    'auditConfigs': [{'service': 'allServices', 'auditLogConfigs': [
        {'logType': 'ADMIN_READ', 'exemptedMembers': ['user:exempt@example.invalid']}, {'logType': 'DATA_WRITE'}]}]}
EMPTY = {'etag': 'empty123='}
SA = {'name': 'projects/' + m.PROJECT + '/serviceAccounts/' + m.BUILDER,
      'email': m.BUILDER, 'projectId': m.PROJECT, 'uniqueId': m.BUILDER_UID, 'disabled': False}
REPO = {'name': prior.REPOSITORY, 'format': 'DOCKER', 'mode': 'STANDARD_REPOSITORY'}


def after(before, target):
    value = m.propose(before, target); value['etag'] = 'after123='; return value


class BaseAccessTests(unittest.TestCase):
    def execute(self, fault=0, replacements=None, save_fault=None, verify_fault=None):
        pafter, rafter = after(BASE, 'PROJECT'), after(EMPTY, 'REPOSITORY')
        values = [(m.ACCOUNT + '\n').encode(), {},
            {'projectId': m.PROJECT, 'projectNumber': prior.NUMBER, 'lifecycleState': 'ACTIVE'},
            SA, [], EMPTY, REPO, BASE, EMPTY, b'', pafter, b'', rafter, pafter, SA, [], EMPTY]
        calls = []; files = {}; checks = []
        def command(args, cap):
            calls.append(args); index = len(calls)
            if index == fault: raise ValueError('SENSITIVE_BACKEND')
            value = (replacements or {}).get(index, values[index - 1])
            return value if isinstance(value, bytes) else json.dumps(value).encode()
        def save(name, value):
            if name == save_fault: raise ValueError('SENSITIVE_PATH')
            self.assertNotIn(name, files); files[name] = copy.deepcopy(value)
            return str(m.ROOT / name)
        def verify(path, expected):
            checks.append(path)
            if Path(path).name == verify_fault: raise ValueError('SENSITIVE_TAMPER')
            self.assertEqual(files[Path(path).name], expected)
        output = io.StringIO()
        with patch.object(m, 'load_dependencies', return_value=(prior, helper, context, SimpleNamespace(command=command))), \
             patch.object(m, 'save', side_effect=save), patch.object(m, 'verify_saved', side_effect=verify), \
             patch.object(m, 'PROJECT_POLICY_SHA', hashlib.sha256(m.canonical(BASE)).hexdigest()), \
             patch.object(m.sys, 'argv', ['runner', '--grant-builder-base-access-once']), contextlib.redirect_stdout(output):
            code = m.main()
        self.assertNotIn('SENSITIVE', output.getvalue())
        self.assertNotIn('synthetic@example.invalid', output.getvalue())
        return code, output.getvalue(), calls, files, checks

    def test_exact_two_bindings_preserve_every_unrelated_field_and_etag(self):
        original = copy.deepcopy(BASE)
        p = m.propose(BASE, 'PROJECT')
        self.assertEqual(BASE, original)
        expected = copy.deepcopy(BASE); expected['bindings'][0]['members'].append(m.MEMBER)
        self.assertEqual(p, expected)
        r = m.propose(EMPTY, 'REPOSITORY')
        self.assertEqual(r, {'etag': EMPTY['etag'], 'version': 1, 'bindings': [
            {'role': 'roles/artifactregistry.writer', 'members': [m.MEMBER]}]})
        with self.assertRaises(ValueError): m.propose(BASE, 'STORAGE')

    def test_postcheck_accepts_only_order_and_server_etag_changes(self):
        p = after(BASE, 'PROJECT')
        p['bindings'].reverse()
        for b in p['bindings']: b['members'].reverse()
        p['auditConfigs'][0]['auditLogConfigs'].reverse()
        self.assertEqual(len(m.verify_after(BASE, p, 'PROJECT')), 64)
        for mutate in (
            lambda x: x['bindings'][1]['condition'].update(expression='true'),
            lambda x: x['bindings'][0]['members'].append('allUsers'),
            lambda x: x['bindings'][2].update(role='roles/editor'),
            lambda x: x['auditConfigs'][0]['auditLogConfigs'][0].update(exemptedMembers=[]),
            lambda x: x['bindings'].pop(), lambda x: x.update(version=1)):
            bad = after(BASE, 'PROJECT'); mutate(bad)
            with self.assertRaises(ValueError): m.verify_after(BASE, bad, 'PROJECT')

    def test_schema_unknown_fields_hidden_conditions_duplicates_and_existing_builder_deny(self):
        for mutate in (lambda x: x.pop('etag'), lambda x: x.update(etag=''),
            lambda x: x.update(version=True), lambda x: x.update(unknown='SENSITIVE'),
            lambda x: x['bindings'][0].update(role='roles/viewer_withcond_123'),
            lambda x: x['bindings'][0].update(members=[m.MEMBER]),
            lambda x: x['bindings'].append(copy.deepcopy(x['bindings'][0])),
            lambda x: x['bindings'][0]['members'].append(x['bindings'][0]['members'][0]),
            lambda x: x['bindings'][1]['condition'].update(unknown='x'),
            lambda x: x['auditConfigs'][0].update(unknown=True)):
            bad = copy.deepcopy(BASE); mutate(bad)
            with self.assertRaises(ValueError): m.propose(bad, 'PROJECT')

    def test_exact_seventeen_commands_two_cas_writes_and_retained_private_files(self):
        code, output, calls, files, checks = self.execute()
        self.assertEqual(code, 0); self.assertEqual(len(calls), 17)
        writes = [c for c in calls if 'set-iam-policy' in c]
        self.assertEqual(writes[0][1:4], ['projects', 'set-iam-policy', m.PROJECT])
        self.assertEqual(writes[0][4], str(m.ROOT / 'project-proposed.json'))
        self.assertEqual(writes[1][1:5], ['artifacts', 'repositories', 'set-iam-policy', prior.REPO_ID])
        self.assertEqual(writes[1][5], str(m.ROOT / 'repository-proposed.json'))
        self.assertEqual(len(writes), 2); self.assertEqual(len(files), 7); self.assertEqual(len(checks), 2)
        self.assertEqual(files['project-proposed.json']['etag'], BASE['etag'])
        self.assertEqual(files['repository-proposed.json']['etag'], EMPTY['etag'])
        for c in calls:
            self.assertIn('--project=' + m.PROJECT, c)
            self.assertFalse(set(c) & {'add-iam-policy-binding', 'storage', 'enable', 'deploy', 'create', 'delete', 'cp', 'print-access-token'})
        record = json.loads(output.split('P8_BASE_ACCESS_RECORD|')[1].splitlines()[0])
        for k in ('effectiveAccessVerified', 'sourceAccessGranted', 'actAsGranted', 'buildReady', 'deploymentPerformed'):
            self.assertIs(record[k], False)

    def test_every_command_failure_including_conflict_stops_no_retry_or_rollback(self):
        for position in range(1, 18):
            with self.subTest(position=position):
                code, output, calls, _, _ = self.execute(fault=position)
                self.assertEqual(code, 1); self.assertEqual(len(calls), position)
                self.assertIn('PRESERVE_NO_RETRY', output); self.assertNotIn('ACCESS_COMPLETE', output)
                self.assertIn('SET_ATTEMPTS|' + str(int(position >= 10) + int(position >= 12)), output)

    def test_resource_replacement_prepolicy_drift_and_postpolicy_drift_fail_closed(self):
        for index, value in ((4, {**SA, 'uniqueId': '1234'}), (5, [{}]), (6, BASE),
            (7, {**REPO, 'name': 'wrong'}), (8, {**BASE, 'etag': 'drift'}),
            (9, BASE), (11, BASE), (13, EMPTY), (14, {**after(BASE, 'PROJECT'), 'etag': 'drift'}),
            (15, {**SA, 'uniqueId': '999'}), (16, [{}]), (17, {**EMPTY, 'etag': 'changed'})):
            with self.subTest(index=index):
                code, output, calls, _, _ = self.execute(replacements={index: value})
                self.assertEqual(code, 1); self.assertEqual(len(calls), index)
                self.assertNotIn('ACCESS_COMPLETE', output)

    def test_preservation_failure_and_tampered_file_prevent_next_write(self):
        for name, expected_calls in [('attempt.claim', 0), ('project-before.json', 9),
            ('repository-before.json', 9), ('project-proposed.json', 9), ('repository-proposed.json', 9),
            ('project-after.json', 11), ('repository-after.json', 13)]:
            code, _, calls, _, _ = self.execute(save_fault=name)
            self.assertEqual(code, 1); self.assertEqual(len(calls), expected_calls)
        for name, expected_calls in [('project-proposed.json', 9), ('repository-proposed.json', 11)]:
            code, _, calls, _, _ = self.execute(verify_fault=name)
            self.assertEqual(code, 1); self.assertEqual(len(calls), expected_calls)

    def test_real_resource_receipt_and_prior_pin_match_not_a_source_grant(self):
        receipt = json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_BUILDER_RESOURCES_PASS_2026_10_18.json').read_text())
        self.assertEqual(receipt['record']['builderUniqueId'], m.BUILDER_UID)
        self.assertEqual(receipt['record']['projectPolicySha256'], m.PROJECT_POLICY_SHA)
        raw = (ROOT / 'tools/package8-sdk14-builder-provision.py').read_bytes()
        self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (m.PRIOR_SIZE, m.PRIOR_SHA))
        source = (ROOT / 'tools/package8-sdk14-builder-base-access.py').read_text()
        for bad in ('unlink(', 'rmtree(', 'shell=True', 'roles/storage.', 'roles/iam.', 'roles/editor'):
            self.assertNotIn(bad, source)


if __name__ == '__main__': unittest.main()
