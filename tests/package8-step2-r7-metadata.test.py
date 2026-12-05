import ast
import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import re
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


projection = load('p8_r7_projection', 'tools/package8-step2-metadata-projection-r7.py')
launcher = load('p8_r7_launcher', 'tools/package8-step2-metadata-launcher-r7.py')
COMMAND = ROOT / 'tools/package8-step2-r7-preflight-command.txt'
PROJECTION = ROOT / 'tools/package8-step2-metadata-projection-r7.py'
LAUNCHER = ROOT / 'tools/package8-step2-metadata-launcher-r7.py'
PATHS = (
    '/home/jvpanettiere/package8-step2-metadata-projection-7f1f592-r7.py',
    '/home/jvpanettiere/package8-step2-metadata-launcher-7f1f592-r7.py',
    '/home/jvpanettiere/pal-p8-step2-metadata-projection-7f1f592-r7.py',
    '/home/jvpanettiere/.pal-p8-step2-metadata-7f1f592-r7',
)


def function(name, build='synthetic', source=None):
    source = source or {'bucket': 'fixed-bucket', 'object': 'fixed-object', 'generation': '1'}
    return {
        'name': projection.function_name(name),
        'buildConfig': {
            'build': f'projects/{projection.PROJECT}/locations/us-central1/builds/{build}',
            'source': {'storageSource': dict(source)},
        },
    }


def build(name='synthetic', source=None):
    source = source or {'bucket': 'fixed-bucket', 'object': 'fixed-object', 'generation': '1'}
    return {
        'name': f'projects/{projection.PROJECT}/locations/us-central1/builds/{name}',
        'status': 'FAILURE',
        'failureInfo': {'type': 'USER_BUILD_STEP'},
        'serviceAccount': (f'projects/{projection.PROJECT}/serviceAccounts/'
                           + projection.BUILD_WORKER),
        'source': {'storageSource': dict(source)},
        'steps': [
            {'status': 'SUCCESS'}, {'status': 'SUCCESS'}, {'status': 'FAILURE'},
        ],
    }


def expected_rows():
    rows = []
    for index, name in enumerate(projection.NAMES):
        item = build(f'synthetic-{index}')
        rows.append(projection.project_row(
            name, 'OK', function(name, f'synthetic-{index}'), 'OK', item))
    return rows


class Tests(unittest.TestCase):
    def test_exact_success_projection_and_fixed_terminal_contract(self):
        rows = expected_rows()
        for row in rows:
            self.assertEqual(row['CLASS'], 'EXPECTED')
            self.assertEqual(row['STATUS'], 'FAILURE')
            self.assertEqual(row['FAILURE_TYPE'], 'USER_BUILD_STEP')
            self.assertEqual(row['WORKER'], 'EXPECTED')
            self.assertEqual(row['SOURCE'], 'MATCH_FUNCTION')
            self.assertEqual(row['STEPS'], 'ONLY_STEP_2_FAILURE')
        text = projection.render(rows, 'UNSET_OVERRIDE_VERIFIED')
        self.assertTrue(launcher.validate_output(text, 0))
        self.assertEqual(text.count('P8_R7_METADATA|'), 7)
        self.assertTrue(text.endswith(
            'P8_R7_TOTAL|FUNCTIONS=7|EXPECTED=7|DRIFT=0|INCOMPLETE=0|DISPOSITION=EXPECTED\n'
            'P8_R7_METADATA_COMPLETE\n'))

    def test_every_metadata_dimension_has_fixed_allowlisted_outcomes(self):
        source = {'bucket': 'fixed-bucket', 'object': 'fixed-object', 'generation': '1'}
        identifier = f'projects/{projection.PROJECT}/locations/us-central1/builds/synthetic'
        baseline = build()
        cases = []
        for value, expected in [('SUCCESS', 'OTHER'), ('SENSITIVE_STATUS', 'INVALID'), (None, 'INVALID')]:
            item = build(); item['status'] = value
            cases.append(('STATUS', item, expected))
        for value, expected in [('PUSH_FAILED', 'OTHER'), ('SENSITIVE_FAILURE', 'INVALID'), (None, 'INVALID')]:
            item = build(); item['failureInfo'] = {'type': value} if value is not None else None
            cases.append(('FAILURE_TYPE', item, expected))
        for value, expected in [
                ('projects/other/serviceAccounts/sensitive@example.com', 'OTHER'),
                (None, 'INVALID')]:
            item = build(); item['serviceAccount'] = value
            cases.append(('WORKER', item, expected))
        item = build(); item['source']['storageSource']['object'] = 'sensitive-secret-object'
        cases.append(('SOURCE', item, 'MISMATCH'))
        item = build(); item['source'] = None
        cases.append(('SOURCE', item, 'INVALID'))
        item = build(); item['steps'][2]['status'] = 'SUCCESS'
        cases.append(('STEPS', item, 'OTHER'))
        item = build(); item['steps'] = [{'status': 'SENSITIVE'}]
        cases.append(('STEPS', item, 'INVALID'))
        for key, item, expected in cases:
            with self.subTest(key=key, expected=expected):
                row = projection.classify_build(item, identifier, tuple(source.values()))
                self.assertEqual(row[key], expected)
                self.assertIn(row[key], projection.ROW_VALUES[key])
                self.assertNotRegex(projection.format_row({
                    'NAME': projection.NAMES[0], 'FUNCTION_GET': 'OK',
                    'BUILD_GET': 'OK', **row,
                }), r'(?i)sensitive|secret|example\.com|other/serviceaccounts')
        invalid = projection.classify_build({'name': 'sensitive'}, identifier, tuple(source.values()))
        self.assertEqual(invalid, {
            'SCHEMA': 'INVALID', 'STATUS': 'UNAVAILABLE',
            'FAILURE_TYPE': 'UNAVAILABLE', 'WORKER': 'UNAVAILABLE',
            'SOURCE': 'UNAVAILABLE', 'STEPS': 'UNAVAILABLE', 'CLASS': 'INCOMPLETE',
        })
        self.assertEqual(projection.classify_build(baseline, identifier, tuple(source.values()))['CLASS'],
                         'EXPECTED')

    def test_function_and_transport_failures_are_fixed_and_fail_closed(self):
        name = projection.NAMES[0]
        for transport in sorted(projection.TRANSPORTS - {'OK'}):
            row = projection.project_row(name, transport, None)
            self.assertEqual(row['FUNCTION_GET'], transport)
            self.assertEqual(row['BUILD_GET'], 'NOT_RUN')
            self.assertEqual(row['CLASS'], 'INCOMPLETE')
        for transport in sorted(projection.TRANSPORTS - {'OK'}):
            row = projection.project_row(name, 'OK', function(name), transport, None)
            self.assertEqual(row['BUILD_GET'], transport)
            self.assertEqual(row['CLASS'], 'INCOMPLETE')
        wrong_case = function(name); wrong_case['name'] = projection.function_name(name.lower())
        self.assertEqual(projection.project_row(name, 'OK', wrong_case)['FUNCTION_GET'], 'MALFORMED')
        malformed = function(name); malformed['buildConfig']['build'] = 'private-sensitive-id'
        self.assertEqual(projection.project_row(name, 'OK', malformed)['FUNCTION_GET'], 'MALFORMED')

    def test_exact_fourteen_gets_and_no_logs_or_source_download(self):
        calls = []
        responses = []
        for index, name in enumerate(projection.NAMES):
            responses.extend([
                ('OK', function(name, f'synthetic-{index}')),
                ('OK', build(f'synthetic-{index}')),
            ])
        def get(opener, url, token):
            calls.append((url, token))
            return responses[len(calls) - 1]
        with patch.object(projection, 'get_json', side_effect=get):
            rows = projection.collect(object(), 'private-token')
        self.assertEqual(len(rows), 7)
        expected = []
        for index, name in enumerate(projection.NAMES):
            expected += [
                'https://cloudfunctions.googleapis.com/v2/' + projection.function_name(name),
                ('https://cloudbuild.googleapis.com/v1/projects/' + projection.PROJECT
                 + f'/locations/us-central1/builds/synthetic-{index}'),
            ]
        self.assertEqual([url for url, _ in calls], expected)
        text = projection.render(rows, 'EXACT')
        self.assertNotIn('private-token', text)
        source = PROJECTION.read_text()
        self.assertNotIn('builds log', source.lower())
        self.assertNotIn('storage.googleapis.com', source.lower())
        self.assertNotIn("method='POST'", source)
        self.assertNotIn('deploy --only', source.lower())
        tree = ast.parse(source)
        forbidden = {'unlink', 'rename', 'remove', 'rmdir', 'chmod', 'mkdir', 'write_text', 'write_bytes'}
        self.assertFalse(forbidden & {
            getattr(node.func, 'attr', '') for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        })

    def test_context_command_is_fixed_bounded_and_process_group_isolated(self):
        captured = []
        class Process:
            pid = 24680
            stdout = io.BytesIO(b'fixed\n')
            def wait(self, timeout):
                captured.append(('wait', timeout))
                return 0
        def popen(args, **kwargs):
            captured.append((args, kwargs))
            return Process()
        with patch.object(projection.subprocess, 'Popen', side_effect=popen), patch.object(
                projection.os, 'killpg', side_effect=ProcessLookupError, create=True):
            self.assertEqual(projection.context_command(['fixed'], 32, True), (0, b'fixed\n'))
        args, kwargs = captured[0]
        self.assertEqual(args[:6], [
            '/usr/bin/timeout', '--signal=TERM', '--kill-after=5s', '30s',
            projection.GCLOUD, 'fixed'])
        self.assertTrue(kwargs['start_new_session'])
        self.assertEqual(kwargs['stdin'], projection.subprocess.DEVNULL)
        self.assertEqual(kwargs['stderr'], projection.subprocess.DEVNULL)
        self.assertEqual(kwargs['env']['CLOUDSDK_CORE_PROJECT'], projection.PROJECT)

    def test_context_output_cap_terminates_exact_group(self):
        calls = []
        class Process:
            pid = 13579
            stdout = io.BytesIO(b'X' * 34)
            def wait(self, timeout):
                calls.append(('wait', timeout))
                return 0
        def killpg(pid, sig):
            calls.append((pid, sig))
            if sig == 0 and any(item == (pid, projection.signal.SIGTERM) for item in calls):
                raise ProcessLookupError
        with patch.object(projection.subprocess, 'Popen', return_value=Process()), patch.object(
                projection.os, 'killpg', side_effect=killpg, create=True):
            self.assertEqual(projection.context_command(['fixed'], 32), (1, b''))
        self.assertIn((13579, projection.signal.SIGTERM), calls)

    def test_output_validator_rejects_missing_duplicate_reordered_conflicting_and_sensitive(self):
        valid = projection.render(expected_rows(), 'EXACT')
        self.assertTrue(launcher.validate_output(valid, 0))
        lines = valid.splitlines()
        cases = []
        missing = lines.copy(); missing.pop(1); cases.append('\n'.join(missing) + '\n')
        duplicate = lines.copy(); duplicate.insert(2, duplicate[1]); cases.append('\n'.join(duplicate) + '\n')
        reordered = lines.copy(); reordered[1], reordered[2] = reordered[2], reordered[1]
        cases.append('\n'.join(reordered) + '\n')
        cases.append(valid.replace('|STATUS=FAILURE|', '|STATUS=SENSITIVE_SECRET|', 1))
        cases.append(valid.replace('|EXPECTED=7|', '|EXPECTED=6|', 1))
        cases.append(valid.replace('P8_R7_METADATA_COMPLETE', 'P8_R7_PRIVATE_COMPLETE'))
        for text in cases:
            self.assertFalse(launcher.validate_output(text, 0))
        for stage in sorted(launcher.STOP_STAGES):
            self.assertTrue(launcher.validate_output(f'P8_R7_STOP|STAGE={stage}\n', 1))
        self.assertFalse(launcher.validate_output('P8_R7_STOP|STAGE=SENSITIVE\n', 1))
        self.assertFalse(launcher.validate_output(valid, 1))

    def test_arbitrary_sensitive_failures_emit_only_fixed_stages(self):
        for failing, expected in [
                ('context', 'ACCOUNT'), ('collect', 'FUNCTION_GET'), ('render', 'OUTPUT')]:
            out = io.StringIO()
            patches = {
                'context': patch.object(projection, 'context',
                                        side_effect=RuntimeError('private@example.com TOKEN=secret')),
                'collect': patch.object(projection, 'collect',
                                        side_effect=RuntimeError('private@example.com TOKEN=secret')),
                'render': patch.object(projection, 'render',
                                       side_effect=RuntimeError('private@example.com TOKEN=secret')),
            }
            context_patch = (patch.object(projection, 'context', return_value=('token', 'EXACT'))
                             if failing != 'context' else patches['context'])
            collect_patch = (patch.object(projection, 'collect', return_value=expected_rows())
                             if failing != 'collect' else patches['collect'])
            render_patch = (patch.object(projection, 'render', return_value='fixed\n')
                            if failing != 'render' else patches['render'])
            with context_patch, collect_patch, render_patch, contextlib.redirect_stdout(out):
                self.assertEqual(projection.main([]), 1)
            self.assertEqual(out.getvalue(), f'P8_R7_STOP|STAGE={expected}\n')
            self.assertNotRegex(out.getvalue(), r'(?i)private|token|secret|example\.com')

    def test_launcher_pin_preflight_and_fresh_paths(self):
        data = PROJECTION.read_bytes()
        self.assertEqual(launcher.DIAGNOSTIC_PIN,
                         (len(data), hashlib.sha256(data).hexdigest()))
        source = LAUNCHER.read_text()
        self.assertIn('contextlib.redirect_stdout', source)
        for forbidden in ('gcloud', 'firebase', 'urllib', 'requests', 'deploy --only'):
            self.assertNotIn(forbidden, source.lower())
        command = COMMAND.read_bytes()
        self.assertTrue(command.endswith(b'\n'))
        self.assertNotIn(b'\r', command)
        self.assertNotIn(b'\\', command)
        self.assertNotIn(b'${', command)
        text = command.decode('ascii')
        self.assertEqual(text.count('\n'), 1)
        self.assertIsNotNone(re.fullmatch(r'[^\\\r\n]+\n', text))
        for path in PATHS:
            self.assertEqual(text.count(path), 2)
        for forbidden in ('gcloud', 'firebase', 'python', 'curl', 'wget', 'rm ', 'mv ',
                          'cp ', 'mkdir ', '>'):
            self.assertNotIn(forbidden, text.lower())


if __name__ == '__main__':
    unittest.main()
