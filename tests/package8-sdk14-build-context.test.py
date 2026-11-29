"""Focused offline orchestration/schema tests; never invoke gcloud or network."""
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
spec = importlib.util.spec_from_file_location('build_context', ROOT / 'tools/package8-sdk14-build-context.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def function(name):
    return {'name': f'projects/{m.PROJECT}/locations/us-central1/functions/{name}',
            'state': 'FAILED', 'updateTime': '2026-09-12T17:24:00.000000001Z',
            'buildConfig': {'runtime': 'nodejs22', 'serviceAccount': f'projects/{m.NUMBER}/serviceAccounts/{m.WORKER}'},
            'serviceConfig': {'serviceAccountEmail': m.RUNTIME, 'environmentVariables': {'PAL_EMPLOYEE_LINK_ACTIVATION_MODE': 'disabled', 'SENSITIVE': 'DO_NOT_PRINT'}},
            'labels': {'firebase-functions-codebase': 'employee-link-v1'}}


def fixture(label):
    if label == 'BUILD_DEFAULT':
        return {'name': f'projects/{m.PROJECT}/locations/us-central1/defaultServiceAccount', 'serviceAccountEmail': m.WORKER}
    if label in ('PROJECT_IAM', 'RUNTIME_IAM'):
        return {'bindings': [{'role': 'roles/logging.logWriter', 'members': ['serviceAccount:' + m.RUNTIME]},
                             {'role': 'roles/editor', 'members': ['serviceAccount:' + m.WORKER]}], 'etag': 'DO_NOT_PRINT'}
    if label == 'RUNTIME':
        return {'email': m.RUNTIME, 'projectId': m.PROJECT, 'uniqueId': '123456', 'disabled': False}
    if label == 'USER_KEYS':
        return []
    if label.startswith('P8_FUNCTION_'):
        return function(m.NAMES[int(label.rsplit('_', 1)[1]) - 1])
    if label == 'FUNCTIONS_INVENTORY':
        return [function(n) for n in m.NAMES]
    return [{'metadata': {'name': 'protected-service', 'uid': 'DO_NOT_PRINT', 'generation': 1},
             'spec': {'template': {'spec': {'containers': [{'env': [{'name': 'SENSITIVE', 'value': 'DO_NOT_PRINT'}]}]}}},
             'status': {'latestReadyRevisionName': 'protected-service-00001-abc'}}]


class BuildContextTests(unittest.TestCase):
    def run_main(self, bad_account=False, bad_project=False, bad_context=False, failure=None, malformed=False):
        calls = []
        mapping = {tuple(args): label for label, args in m.queries()}
        def command(args, cap):
            calls.append((args, cap))
            self.assertEqual(args[0], m.GCLOUD)
            self.assertIn('--project=' + m.PROJECT, args)
            if args[1:3] == ['auth', 'list']:
                self.assertEqual(cap, 256)
                return b'WRONG\n' if bad_account else (m.ACCOUNT + '\n').encode()
            self.assertIn('--account=' + m.ACCOUNT, args)
            if args[1:3] == ['config', 'list']:
                return json.dumps({'auth': {'impersonate_service_account': 'DO_NOT_PRINT'}} if bad_context else {}).encode()
            if args[1:3] == ['projects', 'describe']:
                return json.dumps({'projectId': m.PROJECT, 'projectNumber': m.NUMBER, 'lifecycleState': 'DELETE_REQUESTED' if bad_project else 'ACTIVE'}).encode()
            label = mapping[tuple(args)]
            if label == failure:
                if malformed:
                    return b'{DO_NOT_PRINT sensitive/token/path'
                raise RuntimeError('DO_NOT_PRINT sensitive/token/path')
            return json.dumps(fixture(label)).encode()
        output = io.StringIO()
        with patch.object(m, 'load_helper', return_value=SimpleNamespace(command=command)), patch.object(m.sys, 'argv', ['checker', '--read-only-build-context']), contextlib.redirect_stdout(output):
            code = m.main()
        self.assertNotIn('DO_NOT_PRINT', output.getvalue())
        self.assertNotIn('sensitive/token/path', output.getvalue())
        return code, output.getvalue(), calls

    def test_complete_is_only_metadata_and_exact_18_commands_once(self):
        code, output, calls = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 18)
        self.assertEqual([x[0] for x in calls[3:]], [args for _, args in m.queries()])
        self.assertEqual(len(set(tuple(x[0]) for x in calls)), 18)
        self.assertEqual(output.count('P8_BUILD_CONTEXT|'), 15)
        self.assertIn('P8_BUILD_CONTEXT_COMPLETE', output)
        self.assertIn('INCOMPLETE=TOOLS_ACTAS_COST_PROTECTED_COMPARISON_RELEASE', output)
        self.assertNotIn('DEPLOY_PASS', output)

    def test_session_failure_prevents_all_metadata_queries(self):
        for kwargs, count, stage in [({'bad_account': True}, 1, 'ACCOUNT'), ({'bad_context': True}, 2, 'CONTEXT'), ({'bad_project': True}, 3, 'PROJECT')]:
            code, output, calls = self.run_main(**kwargs)
            self.assertEqual(code, 1)
            self.assertEqual(len(calls), count)
            self.assertEqual(output, 'P8_BUILD_CONTEXT_STOP|' + stage + '\n')

    def test_every_command_and_schema_failure_is_fixed_and_not_retried(self):
        for label, _ in m.queries():
            for malformed, phase in [(False, 'COMMAND'), (True, 'SCHEMA')]:
                with self.subTest(label=label, phase=phase):
                    code, output, calls = self.run_main(failure=label, malformed=malformed)
                    self.assertEqual(code, 1)
                    self.assertEqual(len(calls), 18)
                    self.assertIn('P8_BUILD_CONTEXT_FAIL|' + label + '|' + phase, output)
                    self.assertIn('P8_BUILD_CONTEXT_STOP|PARTIAL', output)
                    self.assertNotIn('P8_BUILD_CONTEXT_COMPLETE', output)

    def test_actual_partial_function_is_not_release_pass(self):
        item = function(m.NAMES[0])
        item['buildConfig']['runtime'] = 'nodejs20'
        item['serviceConfig']['environmentVariables']['PAL_EMPLOYEE_LINK_ACTIVATION_MODE'] = 'SENSITIVE_ENABLED'
        _, _, flags = m.normalize('P8_FUNCTION_1', item)
        self.assertEqual(flags['state'], 'FAILED')
        self.assertFalse(flags['node22'])
        self.assertFalse(flags['disabled'])
        self.assertNotIn('SENSITIVE_ENABLED', json.dumps(flags))
        for path, value in [('name', 'projects/production/locations/us-central1/functions/other'), ('state', 'DO_NOT_PRINT'), ('updateTime', 'DO_NOT_PRINT')]:
            mutated = copy.deepcopy(item)
            mutated[path] = value
            with self.assertRaises(ValueError):
                m.normalize('P8_FUNCTION_1', mutated)

    def test_policy_conditions_keys_and_inventory_schema(self):
        value = fixture('PROJECT_IAM')
        _, _, flags = m.normalize('PROJECT_IAM', value)
        self.assertEqual(flags, {'workerUnconditionalEditor': True, 'runtimeLoggingOnly': True})
        value['bindings'][1]['condition'] = {'expression': 'DO_NOT_PRINT'}
        self.assertFalse(m.normalize('PROJECT_IAM', value)[2]['workerUnconditionalEditor'])
        value['bindings'][0]['condition'] = {'expression': 'DO_NOT_PRINT'}
        self.assertFalse(m.normalize('PROJECT_IAM', value)[2]['runtimeLoggingOnly'])
        self.assertEqual(m.normalize('USER_KEYS', [dict(name='exact-user-key', keyType='USER_MANAGED')])[2], {'zeroUserKeys': False})
        for label, value in [('USER_KEYS', {}), ('PROJECT_IAM', {'bindings': [{'role': 'roles/editor', 'members': 'not-a-list'}]}),
                             ('FUNCTIONS_INVENTORY', [function(m.NAMES[0]), function(m.NAMES[0])]), ('RUN_CENTRAL', [{'name': 'unexpected-v2-shape'}])]:
            with self.assertRaises(ValueError):
                m.normalize(label, value)

    def test_transport_pin_and_readonly_surface(self):
        raw = (ROOT / 'tools/package8-disabled-readback-diagnostic.py').read_bytes()
        self.assertEqual(len(raw), m.HELPER_BYTES)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), m.HELPER_SHA)
        allowed = {('builds', 'get-default-service-account'), ('projects', 'get-iam-policy'), ('iam', 'service-accounts'), ('functions', 'list'), ('functions', 'describe'), ('run', 'services')}
        for _, args in m.queries():
            self.assertIn(tuple(args[1:3]), allowed)
            self.assertFalse(any(x in args for x in ['deploy', 'delete', 'create', 'update', 'set-iam-policy', 'print-access-token']))
            self.assertFalse(any('production' in x or 'impersonate' in x for x in args))
        self.assertEqual(sum(args[1:3] == ['functions', 'describe'] for _, args in m.queries()), 7)

    def test_context_overrides_fail_without_disclosure_or_execution(self):
        m.require_standard_context({'core': {'universe_domain': 'googleapis.com'}, 'auth': {'disable_credentials': 'false'}})
        m.require_standard_context({})
        bad = [{'auth': {key: 'DO_NOT_PRINT'}} for key in ('impersonate_service_account', 'credential_file_override', 'access_token_file', 'disable_credentials')]
        bad += [{'api_endpoint_overrides': {'run': 'DO_NOT_PRINT'}}, {'proxy': {'address': 'DO_NOT_PRINT'}}, {'core': {'universe_domain': 'DO_NOT_PRINT'}}, {'auth': []}]
        for value in bad:
            with self.assertRaises(ValueError):
                m.require_standard_context(value)

    def test_protected_inventory_separates_only_exact_central_p8_names(self):
        values = fixture('FUNCTIONS_INVENTORY')
        protected = function('assignUserRoleV1')
        values.append(protected)
        before = m.normalize('FUNCTIONS_INVENTORY', values)[2]
        self.assertEqual(before['nonP8Count'], 1)
        values[0]['state'] = 'DEPLOYING'
        self.assertEqual(m.normalize('FUNCTIONS_INVENTORY', values)[2], before)
        protected['state'] = 'ACTIVE'
        self.assertNotEqual(m.normalize('FUNCTIONS_INVENTORY', values)[2], before)
        run = {'metadata': {'name': m.NAMES[0].lower()}}
        self.assertEqual(m.normalize('RUN_CENTRAL', [run])[2]['nonP8Count'], 0)
        self.assertEqual(m.normalize('RUN_EAST', [run])[2]['nonP8Count'], 1)


if __name__ == '__main__':
    unittest.main()
