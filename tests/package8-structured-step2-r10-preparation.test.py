import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
DIAG = ROOT / 'tools' / 'package8-structured-step2-diagnosis-r10.py'
PARSER = ROOT / 'tools' / 'package8-structured-step2-parser-r10.py'
LAUNCHER = ROOT / 'tools' / 'package8-structured-step2-launcher-r10.py'
PREFLIGHT = ROOT / 'tools' / 'package8-structured-step2-r10-preflight-command.txt'


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class R13Preparation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = load(DIAG, 'p8_r13_diag')

    def test_route_profiles_are_fixed(self):
        cases = (
            ({}, 'DEFAULT_LEGACY'),
            ({'options': {'logging': 'LOGGING_UNSPECIFIED'}}, 'DEFAULT_LEGACY'),
            ({'options': {'logging': 'LEGACY'}}, 'LEGACY'),
            ({'options': {'logging': 'GCS_ONLY'}, 'logsBucket': 'gs://fixed/path'}, 'GCS_ONLY'),
            ({'options': {'logging': 'STACKDRIVER_ONLY'}}, 'CLOUD_LOGGING_ONLY'),
            ({'options': {'logging': 'CLOUD_LOGGING_ONLY'}}, 'CLOUD_LOGGING_ONLY'),
            ({'options': {'logging': 'NONE'}}, 'NONE'),
        )
        for build, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(self.d.routing_profile(build), expected)

    def test_route_schema_denies_unknown_or_sensitive_values(self):
        cases = (
            None,
            {'options': []},
            {'options': {'logging': 'private@example.com'}},
            {'logsBucket': 'https://token.example'},
            {'options': {'defaultLogsBucketBehavior': 'OTHER'}},
        )
        for build in cases:
            with self.subTest(build=build):
                with self.assertRaises(ValueError):
                    self.d.routing_profile(build)

    def test_build_log_lines_fixed_outcomes(self):
        cases = (
            (b'', ('EMPTY_OUTPUT', [])),
            (b'one\r\ntwo\n', ('VALID', ['one', 'two'])),
            (b'bad\rline', ('OUTPUT_INVALID', [])),
            (b'bad\x00line', ('OUTPUT_INVALID', [])),
            (b'x' * 16385 + b'\n', ('OVERSIZED_LINE', [])),
        )
        for data, expected in cases:
            with self.subTest(expected=expected[0]):
                self.assertEqual(self.d.build_log_lines(data), expected)

    def test_fixed_pnpm_and_buildpack_error_codes(self):
        cases = {
            'ERR_PNPM_LOCKFILE_CONFIG_MISMATCH': 'LOCKFILE_CONFIG_MISMATCH',
            'ERR_PNPM_OUTDATED_LOCKFILE': 'LOCKFILE_CONFIG_MISMATCH',
            'finding pnpm version that matched "999"': 'BAD_PM_VERSION',
            'Ignored build scripts: native-addon. Run pnpm approve-builds': 'INSTALL_SCRIPTS_DISABLED',
            'This project is using pnpm but you have not included the Functions Framework in your dependencies.': 'FUNCTIONS_FRAMEWORK_MISSING',
            'installing pnpm dependencies: command failed': 'PNPM_INSTALL_FAILED',
            'pruning devDependencies: command failed': 'PNPM_PRUNE_FAILED',
        }
        for text, expected in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(self.d.classify_known_error([text]), expected)

    def test_specific_token_beats_wrapper_and_conflict_is_fixed(self):
        self.assertEqual(self.d.classify_known_error([
            'installing pnpm dependencies: ERR_PNPM_OUTDATED_LOCKFILE']),
            'LOCKFILE_CONFIG_MISMATCH')
        self.assertEqual(self.d.classify_known_error([
            'ERR_PNPM_OUTDATED_LOCKFILE', 'EAI_AGAIN']),
            'MULTIPLE_KNOWN_ERROR_TOKENS')
        self.assertEqual(self.d.classify_known_error(['private arbitrary text']),
                         'NO_KNOWN_ERROR_TOKEN')

    def test_real_context_side_effect_is_validated_and_suppressed(self):
        def fixed_context():
            print('P8_CONTEXT|ACCOUNT_EXACT')
            print('P8_CONTEXT|PROJECT_EXACT')
            print('P8_CONTEXT|TOKEN_VALID')
            return 'token'
        outer = io.StringIO()
        with contextlib.redirect_stdout(outer):
            token = self.d.silent_context({'context': fixed_context})
        self.assertEqual(token, 'token')
        self.assertEqual(outer.getvalue(), '')

    def fake_r9(self, raw, build_options=None, transport='OK'):
        build_name = 'projects/pal-safety-hub-staging/locations/us-central1/builds/abc_123'
        function_name = ('projects/pal-safety-hub-staging/locations/us-central1/functions/'
                         'createEmployeeLinkPendingV1')

        def fixed_context():
            print('P8_CONTEXT|ACCOUNT_EXACT')
            print('P8_CONTEXT|PROJECT_EXACT')
            print('P8_CONTEXT|TOKEN_VALID')
            return 'token'

        build = {'steps': [{}, {}, {'id': 'build'}]}
        if build_options is not None:
            build.update(build_options)
        return {
            'context': fixed_context,
            'load_definitions': lambda: {
                'NoRedirect': type('NoRedirect', (), {}),
                'get_json': lambda *_args: (
                    'OK', {'name': function_name, 'buildConfig': {'build': build_name}}),
                'load_postcheck': lambda: {},
            },
            'offline': lambda _defs: (None, {self.d.TARGET: {'name': build_name}}, None),
            'validate_builds': lambda *_args: None,
            'mapping': lambda value: value if isinstance(value, dict) else {},
            'build_name': lambda value: value,
            'build_get': lambda *_args: ('OK', build),
            'step2_fields': lambda *_args: {
                'SCHEMA': 'VALID', 'STATUS': 'FAILURE',
                'FAILURE_TYPE': 'USER_BUILD_STEP', 'WORKER': 'EXPECTED',
                'STEPS': 'ONLY_STEP_2_FAILURE',
            },
            'build_log': lambda name: (transport, raw),
        }

    def run_main(self, fake):
        out = io.StringIO()
        with patch.object(self.d, 'load_r9', return_value=fake), \
                patch.object(self.d.urllib.request, 'build_opener', return_value=object()), \
                patch.object(self.d.sys, 'argv', ['fixed', '--approved-one-routed-build-log']), \
                contextlib.redirect_stdout(out):
            rc = self.d.main()
        return rc, out.getvalue().splitlines()

    def test_composed_main_uses_documented_build_log_route(self):
        seen = []
        fake = self.fake_r9(b'ERR_PNPM_LOCKFILE_CONFIG_MISMATCH\n',
                            {'options': {'logging': 'LEGACY'}})
        original = fake['build_log']
        fake['build_log'] = lambda name: (seen.append(name) or original(name))
        rc, lines = self.run_main(fake)
        self.assertEqual(rc, 0)
        self.assertEqual(len(seen), 1)
        self.assertEqual(lines, [
            'P8_R13_RESULT|NAME=createEmployeeLinkPendingV1|ROUTE=LEGACY|LOG_GET=OK|STATUS=VALID|CODE=LOCKFILE_CONFIG_MISMATCH',
            'P8_R13_COMPLETE',
        ])

    def test_logging_none_skips_build_log(self):
        fake = self.fake_r9(b'private', {'options': {'logging': 'NONE'}})
        fake['build_log'] = lambda _name: self.fail('build log must not run')
        rc, lines = self.run_main(fake)
        self.assertEqual(rc, 0)
        self.assertEqual(lines[0], 'P8_R13_RESULT|NAME=createEmployeeLinkPendingV1|ROUTE=NONE|LOG_GET=NOT_RUN|STATUS=LOGGING_NONE|CODE=NO_KNOWN_ERROR_TOKEN')

    def test_sensitive_log_never_emitted(self):
        rc, lines = self.run_main(self.fake_r9(b'TOKEN=private@example.com\n'))
        self.assertEqual(rc, 0)
        text = '\n'.join(lines)
        self.assertIn('CODE=NO_KNOWN_ERROR_TOKEN', text)
        self.assertNotIn('private', text)
        self.assertNotIn('private@example.com', text)

    def test_parser_conjunctions(self):
        cases = (
            ('P8_R13_RESULT|NAME=createEmployeeLinkPendingV1|ROUTE=LEGACY|LOG_GET=OK|STATUS=VALID|CODE=BAD_PM_VERSION',
             'P8_R13_BUILD_LEVEL=BAD_PM_VERSION|ROUTE=LEGACY'),
            ('P8_R13_RESULT|NAME=createEmployeeLinkPendingV1|ROUTE=GCS_ONLY|LOG_GET=OK|STATUS=EMPTY_OUTPUT|CODE=NO_KNOWN_ERROR_TOKEN',
             'P8_R13_GAP=EMPTY_OUTPUT|ROUTE=GCS_ONLY'),
            ('P8_R13_RESULT|NAME=createEmployeeLinkPendingV1|ROUTE=CLOUD_LOGGING_ONLY|LOG_GET=TIMEOUT|STATUS=EMPTY_OUTPUT|CODE=NO_KNOWN_ERROR_TOKEN',
             'P8_R13_GAP=LOG_TIMEOUT|ROUTE=CLOUD_LOGGING_ONLY'),
            ('P8_R13_RESULT|NAME=createEmployeeLinkPendingV1|ROUTE=NONE|LOG_GET=NOT_RUN|STATUS=LOGGING_NONE|CODE=NO_KNOWN_ERROR_TOKEN',
             'P8_R13_GAP=LOGGING_NONE|ROUTE=NONE'),
        )
        with tempfile.TemporaryDirectory() as td:
            record = Path(td) / 'record'
            for first, expected in cases:
                record.write_text(first + '\nP8_R13_COMPLETE\n', encoding='ascii')
                result = subprocess.run([sys.executable, str(PARSER), str(record)],
                                        capture_output=True, text=True)
                self.assertEqual((result.returncode, result.stderr, result.stdout.strip()),
                                 (0, '', expected))

    def test_parser_rejects_malformed(self):
        with tempfile.TemporaryDirectory() as td:
            record = Path(td) / 'record'
            record.write_text('private sensitive text\n', encoding='ascii')
            result = subprocess.run([sys.executable, str(PARSER), str(record)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr, '')
            self.assertEqual(result.stdout.strip(), 'P8_R13_PARSE_FAIL|STAGE=RECORD')

    def test_parser_rejects_not_run_for_non_none_route(self):
        with tempfile.TemporaryDirectory() as td:
            record = Path(td) / 'record'
            record.write_text(
                'P8_R13_RESULT|NAME=createEmployeeLinkPendingV1|ROUTE=LEGACY|LOG_GET=NOT_RUN|STATUS=EMPTY_OUTPUT|CODE=NO_KNOWN_ERROR_TOKEN\n'
                'P8_R13_COMPLETE\n', encoding='ascii')
            result = subprocess.run([sys.executable, str(PARSER), str(record)],
                                    capture_output=True, text=True)
            self.assertEqual((result.returncode, result.stderr, result.stdout.strip()),
                             (1, '', 'P8_R13_PARSE_FAIL|STAGE=CONJUNCTION'))

    def test_source_uses_no_direct_logging_or_bucket_listing(self):
        source = DIAG.read_text(encoding='utf-8')
        self.assertIn("r9['build_log']", source)
        self.assertNotIn("'logging', 'read'", source)
        self.assertNotIn("'storage',", source)
        self.assertNotIn('logs list', source)

    def test_launcher_pins_and_bounds(self):
        source = LAUNCHER.read_text(encoding='utf-8')
        self.assertIn('start_new_session=True', source)
        self.assertIn("'pal-p8-build-step-diagnostic-b615c95-r9.py'", source)
        self.assertIn("'.pal-p8-routed-build-log-bfd4dcf-r13'", source)
        self.assertNotIn('shell=True', source)
        self.assertNotIn('cleanup', source.lower())

    def test_fresh_preflight_is_absence_only(self):
        source = PREFLIGHT.read_text(encoding='utf-8')
        self.assertEqual(source.count('test ! -e "$p"'), 1)
        self.assertEqual(source.count('test ! -L "$p"'), 1)
        self.assertEqual(source.count('bfd4dcf-r13'), 6)
        self.assertNotIn('rm ', source)
        self.assertNotIn('gcloud', source)


if __name__ == '__main__':
    unittest.main()
