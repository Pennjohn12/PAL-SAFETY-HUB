import contextlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


parser = load('p8_step_parser_r3', 'tools/package8-step2-output-parser-r3.py')
recovery = load('p8_step_recovery_r3', 'tools/package8-step2-evidence-recovery-launcher-r3.py')


def historical(name, category='BUILD_FAILURE', messages=1):
    counts = 0 if messages == 0 else 1
    return (f'P8_CAUSE_HISTORICAL|NAME={name}|STATE=FAILED|PROFILE=EXACT|MESSAGES={messages}'
            '|BUILD_VALID=1|WORKER_EXACT=1|RUNTIME_EXACT=1|SOURCE_PRESENT=1|SERVICE_BINDING=0'
            f'|VALID_TIMESTAMPS=2|MESSAGE_ERRORS={counts}|MESSAGE_WARNINGS=0|MESSAGE_INFO=0|MESSAGE_UNKNOWN=0'
            f'|TYPE_BUILD={counts}|TYPE_RUN=0|TYPE_UNKNOWN=0|DISABLED=0|CATEGORY={category}')


def evidence(category='DEPENDENCY_ENGINE', historical_none=False):
    lines = [historical(name, 'NONE', 0) if historical_none else historical(name) for name in parser.NAMES]
    lines += ['P8_CAUSE_HISTORICAL_TOTAL|FUNCTIONS=7|DEPLOY_EXIT=2|DISPOSITION=BUILD_STAGE_SYSTEMIC|EVIDENCE_SOURCE=FUNCTION_MESSAGES|LOG_CATEGORY=UNCLASSIFIED',
              'P8_CONTEXT|ACCOUNT_EXACT', 'P8_CONTEXT|PROJECT_UNSET_OVERRIDE_VERIFIED', 'P8_CONTEXT|TOKEN_VALID']
    lines += [f'P8_STEP2_BUILD|NAME={name}|FUNCTION_GET=OK|BINDING=EXACT|BUILD_GET=OK|METADATA=EXACT|LOG_GET=OK|CATEGORY={category}' for name in parser.NAMES]
    counts = '|'.join(f'{name}={7 if name == category else 0}' for name in parser.ALL_CATEGORIES)
    lines += [f'P8_STEP2_TOTAL|{counts}|DISPOSITION=SYSTEMIC_{category}',
              'P8_STEP2_DIAGNOSTIC_COMPLETE', 'P8_CAUSE_DIAGNOSTIC_COMPLETE']
    return ('\n'.join(lines) + '\n').encode()


class Tests(unittest.TestCase):
    def test_historical_none_is_only_normalized_for_exact_zero_message_shape(self):
        self.assertEqual(parser.parse_record(evidence(historical_none=True)), ('DEPENDENCY_ENGINE', 'PASS'))
        lines = evidence(historical_none=True).decode().splitlines()
        lines[0] = lines[0].replace('MESSAGES=0', 'MESSAGES=1')
        self.assertEqual(parser.parse_record(('\n'.join(lines) + '\n').encode()),
                         (None, 'HISTORICAL_CATEGORY_INVALID'))
        lines = evidence(historical_none=True).decode().splitlines()
        lines[0] = lines[0].replace('MESSAGE_ERRORS=0', 'MESSAGE_ERRORS=1')
        self.assertEqual(parser.parse_record(('\n'.join(lines) + '\n').encode()),
                         (None, 'HISTORICAL_CATEGORY_INVALID'))

    def test_every_parser_subreason_is_fixed_and_distinct(self):
        cases = {}
        lines = evidence().decode().splitlines(); lines[0] = 'private@example.com TOKEN=secret'
        cases['INPUT_INVALID'] = ('\n'.join(lines) + '\n').encode()
        lines = evidence().decode().splitlines(); del lines[0]
        cases['CARDINALITY_INVALID'] = ('\n'.join(lines) + '\n').encode()
        lines = evidence().decode().splitlines(); lines[0], lines[1] = lines[1], lines[0]
        cases['ORDER_INVALID'] = ('\n'.join(lines) + '\n').encode()
        lines = evidence(historical_none=True).decode().splitlines(); lines[0] = lines[0].replace('MESSAGES=0', 'MESSAGES=1')
        cases['HISTORICAL_CATEGORY_INVALID'] = ('\n'.join(lines) + '\n').encode()
        lines = evidence().decode().splitlines(); lines[11] = lines[11].replace('DEPENDENCY_ENGINE', 'UNKNOWN')
        cases['CURRENT_CATEGORY_INVALID'] = ('\n'.join(lines) + '\n').encode()
        lines = evidence().decode().splitlines(); lines[12] = lines[12].replace('DEPENDENCY_ENGINE', 'DEPENDENCY_LOCK')
        cases['CAUSE_INVALID'] = ('\n'.join(lines) + '\n').encode()
        lines = evidence().decode().splitlines(); lines[20] = 'P8_CAUSE_DIAGNOSTIC_INCOMPLETE'
        cases['TERMINAL_INVALID'] = ('\n'.join(lines) + '\n').encode()
        self.assertEqual(set(cases), set(parser.REASONS))
        for reason, data in cases.items():
            self.assertEqual(parser.parse_record(data), (None, reason))
            out = io.StringIO()
            with patch.object(parser.sys, 'argv', ['parser', 'fixed']), patch.object(parser.Path, 'read_bytes', return_value=data), contextlib.redirect_stdout(out):
                self.assertEqual(parser.main(), 1)
            self.assertEqual(out.getvalue(), f'P8_STEP2_PARSE_FAIL|REASON={reason}\n')
            self.assertNotIn('private', out.getvalue())
            self.assertNotIn('secret', out.getvalue())

    def test_current_unknown_mixed_and_malformed_remain_noncausal(self):
        for category in ('UNKNOWN', 'MIXED', 'MALFORMED'):
            self.assertEqual(parser.parse_record(evidence(category)), (None, 'CURRENT_CATEGORY_INVALID'))

    def test_preserved_evidence_requires_exact_private_manifest_and_controls(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            values = {
                'STARTED': b'STARTED\n', 'diagnostic.stdout': evidence(historical_none=True),
                'diagnostic.stderr': b'', 'diagnostic.exit': b'0\n', 'diagnostic.state': b'COMPLETE\n',
                'parser.stdout': b'P8_STEP2_PARSE_FAIL\n', 'parser.stderr': b'', 'parser.exit': b'1\n',
                'parser.state': b'COMPLETE\n', 'RESULT': b'FAIL\n',
            }
            for name, data in values.items():
                (root / name).write_bytes(data)
            uid = root.stat().st_uid
            mode = lambda value: 0o700 if recovery.stat.S_ISDIR(value) else 0o600
            with patch.object(recovery, 'SOURCE_EVIDENCE', root), patch.object(recovery.os, 'getuid', return_value=uid, create=True), patch.object(recovery.stat, 'S_IMODE', side_effect=mode):
                self.assertEqual(recovery.preserved_diagnostic(), values['diagnostic.stdout'])
                (root / 'unexpected').write_bytes(b'x')
                with self.assertRaises(recovery.Stop) as stopped:
                    recovery.preserved_diagnostic()
                self.assertEqual(stopped.exception.reason, 'EVIDENCE')

    def test_recovery_success_and_parser_failure_are_fixed_only(self):
        parser_data = (ROOT / 'tools/package8-step2-output-parser-r3.py').read_bytes()
        out = io.StringIO()
        with patch.object(recovery, 'stable_file', side_effect=[parser_data, parser_data]), patch.object(recovery, 'absent'), patch.object(recovery, 'preserved_diagnostic', return_value=evidence(historical_none=True)), patch.object(recovery, 'write_new'), patch.object(recovery, 'create_recovery_root'), patch.object(recovery, 'record'), contextlib.redirect_stdout(out):
            self.assertEqual(recovery.main([]), 0)
        self.assertEqual(out.getvalue(), 'P8_STEP2_RECOVERY_PASS\nP8_STEP2_CAUSE=DEPENDENCY_ENGINE\nP8_STEP2_RECOVERY_EXIT=0\n')

        out = io.StringIO()
        invalid = evidence().decode().splitlines(); invalid[0] = 'private@example.com TOKEN=secret'
        invalid = ('\n'.join(invalid) + '\n').encode()
        with patch.object(recovery, 'stable_file', side_effect=[parser_data, parser_data]), patch.object(recovery, 'absent'), patch.object(recovery, 'preserved_diagnostic', return_value=invalid), patch.object(recovery, 'write_new'), patch.object(recovery, 'create_recovery_root'), patch.object(recovery, 'record'), contextlib.redirect_stdout(out):
            self.assertEqual(recovery.main([]), 1)
        self.assertEqual(out.getvalue(), 'P8_STEP2_RECOVERY_FAIL|REASON=INPUT_INVALID\n')
        self.assertNotIn('private', out.getvalue()); self.assertNotIn('secret', out.getvalue())

    def test_recovery_source_is_evidence_only_and_uses_fresh_paths(self):
        source = (ROOT / 'tools/package8-step2-evidence-recovery-launcher-r3.py').read_text()
        parser_data = (ROOT / 'tools/package8-step2-output-parser-r3.py').read_bytes()
        self.assertEqual(recovery.PARSER_PIN, (len(parser_data), __import__('hashlib').sha256(parser_data).hexdigest()))
        self.assertIn('.pal-p8-step2-7f1f592-r2', source)
        self.assertIn('.pal-p8-step2-recovery-7f1f592-r3', source)
        self.assertIn('package8-step2-output-parser-7f1f592-r3.py', source)
        self.assertIn('pal-p8-step2-parser-7f1f592-r3.py', source)
        for forbidden in ('gcloud', 'firebase', 'urllib', 'requests', 'subprocess', 'deploy --only',
                          'add-iam-policy-binding', 'remove-iam-policy-binding'):
            self.assertNotIn(forbidden, source.lower())

    def test_preflight_is_absence_only_for_all_fresh_r3_paths(self):
        source = (ROOT / 'tools/package8-step2-r3-preflight-command.txt').read_text()
        self.assertEqual(source.count('P8_STEP2_R3_PREFLIGHT_PASS'), 1)
        self.assertEqual(source.count('P8_STEP2_R3_PREFLIGHT_FAIL'), 2)
        for name in ('package8-step2-output-parser-7f1f592-r3.py',
                     'package8-step2-evidence-recovery-launcher-7f1f592-r3.py',
                     'pal-p8-step2-parser-7f1f592-r3.py',
                     '.pal-p8-step2-recovery-7f1f592-r3'):
            self.assertEqual(source.count(name), 1)
        for forbidden in ('gcloud', 'firebase', 'curl', 'wget', 'python', 'rm ', 'mv ', 'cp '):
            self.assertNotIn(forbidden, source.lower())


if __name__ == '__main__':
    unittest.main()
