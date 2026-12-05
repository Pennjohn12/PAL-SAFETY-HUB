"""Offline only: exact query plan, real classifiers, mocked transport/provenance."""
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


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m = load('access_gap', 'tools/package8-sdk14-access-gap.py')
p = load('prior_preflight', 'tools/package8-sdk14-final-preflight.py')
fixtures = load('context_tests', 'tests/package8-sdk14-build-context.test.py')
c = fixtures.m


class AccessGapTests(unittest.TestCase):
    def run_main(self, fail=None, malformed=False, session=None, provenance=False, argument=False):
        calls = []
        mapping = {tuple(args): label for label, args in m.queries(c)}
        def command(args, cap):
            calls.append(tuple(args))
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
            label = mapping[tuple(args)]
            if label == fail:
                if malformed:
                    return b'{"SENSITIVE":"token/path/email"'
                raise RuntimeError('SENSITIVE token/path/email')
            value = fixtures.fixture('PROJECT_IAM') if label == 'PROJECT_IAM' else fixtures.function(c.NAMES[int(label.split('_')[1])-1])
            return json.dumps(value).encode()
        output = io.StringIO()
        with patch.object(m, 'load_dependencies', side_effect=ValueError('SENSITIVE') if provenance else None,
                          return_value=(p, c, SimpleNamespace(command=command))), \
                patch.object(m.sys, 'argv', ['checker', 'wrong' if argument else '--read-only-access-gap']), \
                contextlib.redirect_stdout(output):
            code = m.main()
        self.assertNotIn('SENSITIVE', output.getvalue())
        self.assertNotIn('DO_NOT_PRINT', output.getvalue())
        self.assertNotIn('token/path/email', output.getvalue())
        return code, output.getvalue(), calls

    def test_exact_eleven_calls_only_no_buckets_agents_or_token(self):
        code, output, calls = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 11)
        self.assertEqual(len(set(calls)), 11)
        self.assertEqual(calls[3:], [tuple(args) for _, args in m.queries(c)])
        self.assertEqual(output.count('P8_ACCESS_GAP_RECORD|'), 8)
        for forbidden in ('storage', 'service-accounts', 'print-access-token', 'deploy', 'set-iam-policy'):
            self.assertFalse(any(forbidden in args for args in calls))
        self.assertIn('OBSERVATIONS_COMPLETE', output)
        self.assertIn('"releaseReady":false', output)
        self.assertIn('INCOMPLETE=', output)

    def test_each_failure_is_fixed_once_and_does_not_erase_other_observations(self):
        for label, _ in m.queries(c):
            for malformed, phase in ((False, 'COMMAND'), (True, 'SCHEMA')):
                with self.subTest(label=label, phase=phase):
                    code, output, calls = self.run_main(label, malformed)
                    self.assertEqual(code, 1)
                    self.assertEqual(len(calls), 11)
                    self.assertEqual(output.count('P8_ACCESS_GAP_RECORD|'), 7)
                    self.assertIn('P8_ACCESS_GAP_FAIL|' + label + '|' + phase, output)
                    self.assertIn('STOP|PARTIAL', output)

    def test_session_provenance_and_arguments_stop_before_metadata(self):
        for kwargs, count, stage in [({'session':'ACCOUNT'},1,'ACCOUNT'), ({'session':'CONTEXT'},2,'CONTEXT'),
                                     ({'session':'PROJECT'},3,'PROJECT'), ({'provenance':True},0,'PROVENANCE'),
                                     ({'argument':True},0,'ARGUMENT')]:
            code, output, calls = self.run_main(**kwargs)
            self.assertEqual((code,len(calls)), (1,count))
            self.assertEqual(output, 'P8_ACCESS_GAP_STOP|' + stage + '\n')

    def test_field_missing_mismatch_invalid_and_typed_zero_are_distinct(self):
        self.assertEqual(m.field_status({}, 'a.b', 'disabled'), 'ABSENT')
        self.assertEqual(m.field_status({'a':None}, 'a.b', 'disabled'), 'INVALID')
        self.assertEqual(m.field_status({'a':{'b':'SENSITIVE'}}, 'a.b', 'disabled'), 'MISMATCH')
        self.assertEqual(m.field_status({'a':{'b':'disabled'}}, 'a.b', 'disabled'), 'MATCH')
        for invalid in (False, None, '0', [], {}):
            self.assertEqual(m.field_status({'a':invalid}, 'a', 0), 'INVALID')
        self.assertEqual(m.field_status({'a':0}, 'a', 0), 'MATCH')
        self.assertEqual(m.field_status({'a':{'x':False}}, 'a', {'x':''}), 'INVALID')

    def test_actual_function_projection_privacy_and_prior_match(self):
        for i, name in enumerate(c.NAMES, 1):
            value = fixtures.function(name)
            saved = copy.deepcopy(value)
            value['environment'] = 'GEN_2'
            result = m.function_summary(c, i, value)
            self.assertEqual(result['checks']['serviceConfig.serviceAccountEmail'], 'MATCH')
            self.assertEqual(result['checks']['serviceConfig.environmentVariables.PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT'], 'ABSENT')
            self.assertEqual(result['checks']['environment'], 'MATCH')
            self.assertNotIn('DO_NOT_PRINT', json.dumps(result))
            record, _ = c.function_record(value, name)
            with patch.object(m, 'PRIOR_FUNCTION_SHAS', (c.digest(record),)*7):
                self.assertTrue(m.function_summary(c, i, value)['priorProjectionMatches'])
            self.assertEqual(value, {**saved, 'environment':'GEN_2'})
            for key, bad in [('name','other'), ('state','SENSITIVE'), ('updateTime','bad')]:
                with self.assertRaises(ValueError):
                    m.function_summary(c, i, {**value, key:bad})

    def test_expected_role_with_extra_role_is_not_reported_missing(self):
        principal = 'serviceAccount:' + p.agent_email('FUNCTIONS')
        role = p.AGENTS['FUNCTIONS'][1]
        value = {'bindings':[{'role':role,'members':[principal]},
                             {'role':'roles/editor','members':[principal]},
                             {'role':role,'members':[principal],'condition':{'expression':'SENSITIVE'}}]}
        result = m.iam_summary(p, c, value)
        item = result['agents']['FUNCTIONS']
        self.assertTrue(item['requiredUnconditionalPresent'])
        self.assertEqual((item['requiredConditionalCount'],item['otherBindingCount']), (1,1))
        self.assertFalse(result['effectiveAuthorityVerified'])
        self.assertNotIn(principal, json.dumps(result))
        self.assertNotIn('SENSITIVE', json.dumps(result))
        value['bindings'].pop(0)
        self.assertFalse(m.iam_summary(p,c,value)['agents']['FUNCTIONS']['requiredUnconditionalPresent'])
        self.assertFalse(m.iam_summary(p,c,{'bindings':[]})['agents']['FUNCTIONS']['requiredUnconditionalPresent'])

    def test_duplicate_keys_nonfinite_and_malformed_json_rejected(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":{"b":1,"b":2}}', b'{"a":NaN}', b'{"a":Infinity}', b'bad'):
            with self.assertRaises(ValueError):
                m.parse(raw)
        self.assertEqual(m.parse(b'{"a":0}'), {'a':0})

    def test_historical_files_and_roots_are_pinned_not_rewritten(self):
        raw = (ROOT / 'tools' / m.PRIOR_FILE).read_bytes()
        self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (m.PRIOR_BYTES,m.PRIOR_SHA))
        for name, (size, sha) in p.PINS.items():
            data = (ROOT / 'tools' / name).read_bytes()
            self.assertEqual((len(data),hashlib.sha256(data).hexdigest()), (size,sha))
        self.assertEqual(m.PRIOR_ROOT, p.ROOT)
        self.assertNotEqual(m.ROOT, p.ROOT)


if __name__ == '__main__':
    unittest.main()
