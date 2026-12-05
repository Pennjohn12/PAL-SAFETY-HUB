import ast
from contextlib import redirect_stdout
from io import StringIO
import importlib.util
from pathlib import Path
import socket
import stat
import unittest
from unittest.mock import patch
import urllib.error
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / 'tools/package8-disabled-readback-diagnostic.py'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load('readback', 'tools/package8-disabled-readback-diagnostic.py')
p = load('post_fixture', 'tests/package8-disabled-postcheck.test.py')


class Response:
    status = 200
    headers = {}
    def __init__(self, url, body=b'{}'):
        self.url, self.body = url, body
    def __enter__(self): return self
    def __exit__(self, *args): return None
    def geturl(self): return self.url
    def read(self, cap): return self.body


class Tests(unittest.TestCase):
    def test_optional_debug_log_is_bounded_and_unknown_extras_still_fail(self):
        root = SOURCE.parent
        metadata = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=42)
        base = set(m.BASE_FILES)
        for extra, permitted in [(set(), True), ({'firebase-debug.log'}, True), ({'unreviewed.txt'}, False)]:
            entries = [SimpleNamespace(name=name) for name in sorted(base | extra)]
            with patch.object(m, 'ROOT', root), patch.object(Path, 'lstat', return_value=metadata), \
                 patch.object(m.os, 'getuid', return_value=42, create=True), \
                 patch.object(m.os, 'scandir', return_value=entries), \
                 patch.object(m, 'read_fd', return_value=(b'', metadata)) as read_fd:
                if permitted:
                    result = m.evidence_files()
                    self.assertEqual(set(result), base | extra)
                    if extra:
                        self.assertIn(((root / 'firebase-debug.log'), 4194304), [call.args for call in read_fd.call_args_list])
                    self.assertTrue(all(len(call.args) == 2 for call in read_fd.call_args_list))
                else:
                    with self.assertRaisesRegex(ValueError, '^evidence names$'):
                        m.evidence_files()
                    read_fd.assert_not_called()

    def test_static_boundary_has_no_mutating_http_or_filesystem_calls(self):
        source = SOURCE.read_text(encoding='utf-8')
        tree = ast.parse(source)
        self.assertNotIn("method='POST'", source)
        self.assertNotIn(':setIamPolicy', source)
        self.assertNotIn("'deploy', '--only'", source)
        self.assertNotIn("'functions', 'list'", source)
        self.assertNotIn("'run', 'services', 'list'", source)
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        forbidden = {'write', 'write_text', 'write_bytes', 'unlink', 'remove', 'rmdir', 'mkdir', 'replace', 'rename'}
        self.assertFalse(forbidden.intersection({getattr(node.func, 'attr', '') for node in calls}))

    def test_fixed_scope_has_only_seven_function_run_and_policy_urls(self):
        urls = m.allowed_urls()
        self.assertEqual(len(urls), 35)
        self.assertFalse(any('/functions?' in url or '/services?' in url for url in urls))
        class NoRequests:
            def open(self, *args, **kwargs): raise AssertionError('escaped scope')
        with self.assertRaises(ValueError):
            m.get_json(NoRequests(), 'https://run.googleapis.com/v2/projects/production/locations/us-central1/services/x', 'synthetic')

    def test_transport_outcomes_are_fixed_and_never_raise_details(self):
        url = sorted(m.allowed_urls())[0]
        class Opener:
            def __init__(self, value): self.value = value
            def open(self, *args, **kwargs):
                if isinstance(self.value, Exception): raise self.value
                return Response(url, self.value)
        error_404 = urllib.error.HTTPError(url, 404, 'private text', {}, None)
        error_403 = urllib.error.HTTPError(url, 403, 'private text', {}, None)
        for value, expected in [(error_404, 'NOT_FOUND'), (error_403, 'FORBIDDEN'),
                                (socket.timeout('private'), 'TIMEOUT'), (b'not-json', 'MALFORMED')]:
            self.assertEqual(m.get_json(Opener(value), url, 'synthetic')[0], expected)
        self.assertEqual(m.get_json(Opener(b'x' * 2097153), url, 'synthetic')[0], 'MALFORMED')

    def test_active_context_uses_only_three_bounded_read_commands(self):
        values = [(m.ACCOUNT + '\n').encode(), (m.PROJECT + '\n').encode(), b'abcdefghijklmnopqrstuvwx\n']
        with patch.object(m, 'command', side_effect=values) as command:
            self.assertEqual(m.active_context_and_token(), 'abcdefghijklmnopqrstuvwx')
        self.assertEqual(command.call_count, 3)
        self.assertEqual(command.call_args_list[0].args[0][1:3], ['auth', 'list'])
        self.assertEqual(command.call_args_list[1].args[0][1:3], ['config', 'get-value'])
        self.assertEqual(command.call_args_list[2].args[0][1:3], ['auth', 'print-access-token'])

    def test_home_pin_allows_only_upload_modes_and_evidence_stays_private(self):
        with patch.object(m, 'read_fd', return_value=(b'x', None)) as read_fd, \
             patch.object(m.hashlib, 'sha256') as sha:
            sha.return_value.hexdigest.return_value = 'digest'
            with patch.object(m, 'HOME', SOURCE.parent):
                self.assertEqual(m.read_home_pin(SOURCE.name, 1, 'digest'), b'x')
        self.assertEqual(read_fd.call_args.args[2], (0o600, 0o644))
        self.assertEqual(m.read_fd.__defaults__, ((0o600,),))

    def test_conforming_absent_partial_drift_and_unverifiable(self):
        name = m.NAMES[0]
        function, run = p.fixture(name)
        policy = {'bindings': [{'role': 'roles/run.invoker', 'members': ['allUsers']}]}
        cases = [(('OK', function, 'OK', run, 'OK', policy), 'CONFORMING'),
                 (('NOT_FOUND', None, 'NOT_FOUND', None, 'SKIPPED', None), 'ABSENT'),
                 (('OK', function, 'NOT_FOUND', None, 'SKIPPED', None), 'PARTIAL'),
                 (('OK', function, 'OK', run, 'OK', {'bindings': []}), 'DRIFT'),
                 (('FORBIDDEN', None, 'OK', run, 'OK', policy), 'UNVERIFIABLE')]
        for args, expected in cases:
            line, result = m.reconcile(name, *args, p.m)
            self.assertEqual(result, expected)
            self.assertIn('|CLASS=' + expected + '|', line)

    def test_nested_malformed_200_shapes_always_yield_one_fixed_line(self):
        name = m.NAMES[0]
        base_function, base_run = p.fixture(name)
        malformed = [
            dict(base_function, labels=[]), dict(base_function, buildConfig=[]),
            dict(base_function, serviceConfig=[]),
            dict(base_function, serviceConfig={'environmentVariables': []}),
            dict(base_run, trafficStatuses=[None]), dict(base_run, template=[]),
            dict(base_run, template={'containers': [None]}),
            dict(base_run, template={'containers': [{'resources': [], 'env': []}], 'scaling': []}),
            {'bindings': [{'role': 'roles/run.invoker', 'members': {'private': 'value'}}]}]
        for value in malformed:
            function = value if 'buildConfig' in value or 'serviceConfig' in value or 'labels' in value else base_function
            run = value if 'trafficStatuses' in value or 'template' in value else base_run
            policy = value if 'bindings' in value else {'bindings': []}
            line, classification = m.reconcile(name, 'OK', function, 'OK', run, 'OK', policy, p.m)
            self.assertEqual(line.count('\n'), 0)
            self.assertEqual(line.count('P8_READBACK_RESOURCE|'), 1)
            self.assertIn(classification, ('DRIFT', 'UNVERIFIABLE'))

    def test_malformed_first_service_continues_through_all_seven(self):
        responses = []
        for index, name in enumerate(m.NAMES):
            function, run = p.fixture(name)
            if index == 0:
                function['serviceConfig'] = []
            responses.extend((('OK', function), ('OK', run),
                              ('OK', {'bindings': [{'role': 'roles/run.invoker', 'members': ['allUsers']}]})))
        output = StringIO()
        with patch.object(m.sys, 'argv', ['diagnostic', '--read-only-seven-staging']), \
             patch.object(m, 'evidence_files', return_value={}), \
             patch.object(m, 'evidence_summary', return_value='P8_READBACK_EVIDENCE|SYNTHETIC'), \
             patch.object(m, 'load_postcheck', return_value=p.m), \
             patch.object(m, 'active_context_and_token', return_value='synthetic-token'), \
             patch.object(m, 'get_json', side_effect=responses) as get_json, redirect_stdout(output):
            self.assertEqual(m.main(), 0)
        self.assertEqual(get_json.call_count, 21)
        self.assertEqual(output.getvalue().count('P8_READBACK_RESOURCE|'), 7)
        self.assertIn('P8_READBACK_TOTAL|CONFORMING=6|DRIFT=1|PARTIAL=0|ABSENT=0|UNVERIFIABLE=0', output.getvalue())

    def test_evidence_summary_binds_exact_schema_and_monotonic_timeline(self):
        def item(value):
            data = value if isinstance(value, bytes) else (json.dumps(value, separators=(',', ':')) + '\n').encode()
            return data, SimpleNamespace(st_size=len(data))
        import json
        files = {
            'RESULT': item(b'P8_DISABLED_DEPLOY_STOP|READBACK\n'),
            'STARTED': item({'at': '2026-09-12T12:00:00Z', 'project': m.PROJECT, 'sourceArchiveSha256': m.SOURCE_SHA}),
            'preflight.json': item({'project': m.PROJECT, 'region': m.REGION, 'sourceArchiveSha256': m.SOURCE_SHA,
                                    'observedAt': '2026-09-12T12:01:00Z', 'p8Functions': [], 'p8RunServices': [],
                                    'protectedBaselinesMatch': True, 'readinessPassed': True,
                                    'billingDisposition': 'fresh-reviewed-project-costs'}),
            'deploy-start.json': item({'at': '2026-09-12T12:02:00Z'}),
            'deploy-exit.json': item({'at': '2026-09-12T12:03:00Z', 'exit': 0}),
            'deploy.log': item(b'synthetic')}
        self.assertIn('|DEPLOY_EXIT=0|', m.evidence_summary(files))
        files['deploy-start.json'] = item({'at': '2026-09-12T11:00:00Z'})
        with self.assertRaises(ValueError):
            m.evidence_summary(files)

    def test_iam_output_never_exposes_unexpected_members(self):
        policy = {'bindings': [{'role': 'roles/run.invoker', 'members': ['user:private@example.com']}]}
        self.assertEqual(m.iam_class('OK', policy), 'UNEXPECTED')

    def test_argument_gate_precedes_evidence_and_network(self):
        with patch.object(m.sys, 'argv', ['diagnostic']), patch.object(m, 'evidence_files') as evidence, patch.object(m, 'active_context_and_token') as token:
            self.assertEqual(m.main(), 1)
            evidence.assert_not_called(); token.assert_not_called()

    def test_main_uses_exact_gets_and_does_not_persist_token(self):
        responses = []
        for name in m.NAMES:
            function, run = p.fixture(name)
            responses.extend((('OK', function), ('OK', run),
                              ('OK', {'bindings': [{'role': 'roles/run.invoker', 'members': ['allUsers']}]})))
        with patch.object(m.sys, 'argv', ['diagnostic', '--read-only-seven-staging']), \
             patch.object(m, 'evidence_files', return_value={}), \
             patch.object(m, 'evidence_summary', return_value='P8_READBACK_EVIDENCE|SYNTHETIC'), \
             patch.object(m, 'load_postcheck', return_value=p.m), \
             patch.object(m, 'active_context_and_token', return_value='synthetic-token'), \
             patch.object(m, 'get_json', side_effect=responses) as get_json:
            self.assertEqual(m.main(), 0)
            self.assertEqual(get_json.call_count, 21)
            self.assertTrue(all(call.args[2] == 'synthetic-token' for call in get_json.call_args_list))


if __name__ == '__main__':
    unittest.main()
