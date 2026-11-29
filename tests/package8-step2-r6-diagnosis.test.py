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


parser = load('p8_step_parser_r6', 'tools/package8-step2-output-parser-r6.py')
recovery = load('p8_step_recovery_r6', 'tools/package8-step2-evidence-recovery-launcher-r6.py')
COMMAND = ROOT / 'tools/package8-step2-r6-preflight-command.txt'
PATHS = (
    '/home/jvpanettiere/package8-step2-output-parser-7f1f592-r6.py',
    '/home/jvpanettiere/package8-step2-evidence-recovery-launcher-7f1f592-r6.py',
    '/home/jvpanettiere/pal-p8-step2-parser-7f1f592-r6.py',
    '/home/jvpanettiere/.pal-p8-step2-recovery-7f1f592-r6',
)


def historical(name, category='NONE'):
    return (f'P8_CAUSE_HISTORICAL|NAME={name}|STATE=FAILED|PROFILE=EXACT|MESSAGES=0'
            '|BUILD_VALID=1|WORKER_EXACT=1|RUNTIME_EXACT=1|SOURCE_PRESENT=1|SERVICE_BINDING=0'
            '|VALID_TIMESTAMPS=2|MESSAGE_ERRORS=0|MESSAGE_WARNINGS=0|MESSAGE_INFO=0|MESSAGE_UNKNOWN=0'
            f'|TYPE_BUILD=0|TYPE_RUN=0|TYPE_UNKNOWN=0|DISABLED=0|CATEGORY={category}')


def evidence(category='DEPENDENCY_ENGINE'):
    lines = [historical(name) for name in parser.NAMES]
    lines += [
        'P8_CAUSE_HISTORICAL_TOTAL|FUNCTIONS=7|DEPLOY_EXIT=2|DISPOSITION=BUILD_STAGE_SYSTEMIC|EVIDENCE_SOURCE=FUNCTION_MESSAGES|LOG_CATEGORY=UNCLASSIFIED',
        'P8_CONTEXT|ACCOUNT_EXACT',
        'P8_CONTEXT|PROJECT_UNSET_OVERRIDE_VERIFIED',
        'P8_CONTEXT|TOKEN_VALID',
    ]
    lines += [
        f'P8_STEP2_BUILD|NAME={name}|FUNCTION_GET=OK|BINDING=EXACT|BUILD_GET=OK|METADATA=EXACT|LOG_GET=OK|CATEGORY={category}'
        for name in parser.NAMES
    ]
    counts = '|'.join(f'{name}={7 if name == category else 0}' for name in parser.ALL_CATEGORIES)
    lines += [
        f'P8_STEP2_TOTAL|{counts}|DISPOSITION=SYSTEMIC_{category}',
        'P8_STEP2_DIAGNOSTIC_COMPLETE',
        'P8_CAUSE_DIAGNOSTIC_COMPLETE',
    ]
    return ('\n'.join(lines) + '\n').encode()


def changed(index, old, new):
    lines = evidence().decode().splitlines()
    if old not in lines[index]:
        raise AssertionError(old)
    lines[index] = lines[index].replace(old, new, 1)
    return ('\n'.join(lines) + '\n').encode()


class Tests(unittest.TestCase):
    def test_valid_contract_and_every_causal_success_shape(self):
        for category in parser.CAUSAL:
            self.assertEqual(parser.parse_record(evidence(category)), (category, 'PASS'))
        historical_active = changed(0, 'CATEGORY=NONE', 'CATEGORY=BUILD_FAILURE')
        self.assertEqual(parser.parse_record(historical_active), ('DEPENDENCY_ENGINE', 'PASS'))

    def test_every_fixed_reason_has_a_deterministic_fixture(self):
        lines = evidence().decode().splitlines()
        missing = lines.copy(); missing.pop()
        cases = {
            'INPUT_TYPE': 'not-bytes',
            'INPUT_SIZE': b'',
            'INPUT_ENCODING': b'\xff\n',
            'INPUT_FRAMING': evidence().replace(b'\n', b'\r\n', 1),
            'LINE_COUNT': ('\n'.join(missing) + '\n').encode(),
            'HISTORICAL_PREFIX': changed(0, 'P8_CAUSE_HISTORICAL', 'SENSITIVE_PRIVATE_PREFIX'),
            'HISTORICAL_FIELDS': changed(0, '|STATE=FAILED|PROFILE=EXACT', '|PROFILE=EXACT|STATE=FAILED'),
            'HISTORICAL_NAME': changed(0, parser.NAMES[0], 'wrongCaseName'),
            'HISTORICAL_STATE': changed(0, 'STATE=FAILED', 'STATE=SENSITIVE'),
            'HISTORICAL_PROFILE': changed(0, 'PROFILE=EXACT', 'PROFILE=SENSITIVE'),
            'HISTORICAL_MESSAGES': changed(0, 'MESSAGES=0', 'MESSAGES=100'),
            'HISTORICAL_FLAGS': changed(0, 'BUILD_VALID=1', 'BUILD_VALID=2'),
            'HISTORICAL_TIMESTAMPS': changed(0, 'VALID_TIMESTAMPS=2', 'VALID_TIMESTAMPS=3'),
            'HISTORICAL_COUNTERS': changed(0, 'MESSAGE_ERRORS=0', 'MESSAGE_ERRORS=100'),
            'HISTORICAL_CATEGORY': changed(0, 'MESSAGES=0', 'MESSAGES=1'),
            'HISTORICAL_TOTAL_PREFIX': changed(7, 'P8_CAUSE_HISTORICAL_TOTAL', 'SENSITIVE_TOTAL'),
            'HISTORICAL_TOTAL_FIELDS': changed(7, '|FUNCTIONS=7|DEPLOY_EXIT=2', '|DEPLOY_EXIT=2|FUNCTIONS=7'),
            'HISTORICAL_TOTAL_VALUES': changed(7, 'FUNCTIONS=7', 'FUNCTIONS=8'),
            'HISTORICAL_TOTAL_CATEGORY': changed(7, 'LOG_CATEGORY=UNCLASSIFIED', 'LOG_CATEGORY=SENSITIVE'),
            'CONTEXT_ACCOUNT': changed(8, 'ACCOUNT_EXACT', 'ACCOUNT_SENSITIVE'),
            'CONTEXT_PROJECT': changed(9, 'PROJECT_UNSET_OVERRIDE_VERIFIED', 'PROJECT_SENSITIVE'),
            'CONTEXT_TOKEN': changed(10, 'TOKEN_VALID', 'TOKEN_SENSITIVE'),
            'CURRENT_PREFIX': changed(11, 'P8_STEP2_BUILD', 'SENSITIVE_CURRENT'),
            'CURRENT_FIELDS': changed(11, '|FUNCTION_GET=OK|BINDING=EXACT', '|BINDING=EXACT|FUNCTION_GET=OK'),
            'CURRENT_NAME': changed(11, parser.NAMES[0], 'wrongCaseName'),
            'CURRENT_FUNCTION_GET': changed(11, 'FUNCTION_GET=OK', 'FUNCTION_GET=SENSITIVE'),
            'CURRENT_BINDING': changed(11, 'BINDING=EXACT', 'BINDING=SENSITIVE'),
            'CURRENT_BUILD_GET': changed(11, 'BUILD_GET=OK', 'BUILD_GET=SENSITIVE'),
            'CURRENT_METADATA': changed(11, 'METADATA=EXACT', 'METADATA=SENSITIVE'),
            'CURRENT_LOG_GET': changed(11, 'LOG_GET=OK', 'LOG_GET=SENSITIVE'),
            'CURRENT_CATEGORY': changed(11, 'CATEGORY=DEPENDENCY_ENGINE', 'CATEGORY=UNKNOWN'),
            'CAUSE_CONSISTENCY': changed(12, 'CATEGORY=DEPENDENCY_ENGINE', 'CATEGORY=DEPENDENCY_LOCK'),
            'TOTAL_PREFIX': changed(18, 'P8_STEP2_TOTAL', 'SENSITIVE_COUNTS'),
            'TOTAL_FIELDS': changed(18, '|DEPENDENCY_ENGINE=7|DEPENDENCY_LOCK=0', '|DEPENDENCY_LOCK=0|DEPENDENCY_ENGINE=7'),
            'TOTAL_COUNTS': changed(18, 'DEPENDENCY_ENGINE=7', 'DEPENDENCY_ENGINE=6'),
            'TOTAL_DISPOSITION': changed(18, 'SYSTEMIC_DEPENDENCY_ENGINE', 'SYSTEMIC_DEPENDENCY_LOCK'),
            'TERMINAL_STEP2': changed(19, 'P8_STEP2_DIAGNOSTIC_COMPLETE', 'SENSITIVE_STEP2'),
            'TERMINAL_CAUSE': changed(20, 'P8_CAUSE_DIAGNOSTIC_COMPLETE', 'SENSITIVE_CAUSE'),
        }
        self.assertEqual(set(cases), set(parser.REASONS))
        for reason, data in cases.items():
            with self.subTest(reason=reason):
                self.assertEqual(parser.parse_record(data), (None, reason))
                out = io.StringIO()
                with patch.object(parser.sys, 'argv', ['parser', 'fixed']), patch.object(
                        parser.Path, 'read_bytes', return_value=data), contextlib.redirect_stdout(out):
                    self.assertEqual(parser.main(), 1)
                self.assertEqual(out.getvalue(), f'P8_STEP2_PARSE_FAIL|REASON={reason}\n')
                self.assertNotRegex(out.getvalue(), r'(?i)sensitive|private|secret')

    def test_duplicate_missing_reordered_and_conflicting_fields_fail_closed(self):
        fixtures = []
        fixtures.append(changed(0, '|STATE=FAILED', '|NAME=duplicate|STATE=FAILED'))
        fixtures.append(changed(0, '|STATE=FAILED', ''))
        fixtures.append(changed(0, '|STATE=FAILED|PROFILE=EXACT', '|PROFILE=EXACT|STATE=FAILED'))
        for data in fixtures:
            self.assertEqual(parser.parse_record(data), (None, 'HISTORICAL_FIELDS'))
        nonzero_none = changed(0, 'MESSAGE_ERRORS=0', 'MESSAGE_ERRORS=1')
        self.assertEqual(parser.parse_record(nonzero_none), (None, 'HISTORICAL_CATEGORY'))
        duplicate_category = changed(0, 'CATEGORY=NONE', 'CATEGORY=BUILD_FAILURE,BUILD_FAILURE')
        self.assertEqual(parser.parse_record(duplicate_category), (None, 'HISTORICAL_CATEGORY'))

    def test_current_status_fields_are_exact_and_separately_classified(self):
        self.assertEqual(parser.parse_record(evidence()), ('DEPENDENCY_ENGINE', 'PASS'))
        malformed = (
            changed(11, '|FUNCTION_GET=OK', '|NAME=duplicate|FUNCTION_GET=OK'),
            changed(11, '|FUNCTION_GET=OK', ''),
            changed(11, '|FUNCTION_GET=OK|BINDING=EXACT', '|BINDING=EXACT|FUNCTION_GET=OK'),
        )
        for data in malformed:
            self.assertEqual(parser.parse_record(data), (None, 'CURRENT_FIELDS'))
        cases = (
            ('FUNCTION_GET=OK', 'FUNCTION_GET=NOT_FOUND', 'CURRENT_FUNCTION_GET'),
            ('BINDING=EXACT', 'BINDING=DRIFT', 'CURRENT_BINDING'),
            ('BUILD_GET=OK', 'BUILD_GET=DENIED', 'CURRENT_BUILD_GET'),
            ('METADATA=EXACT', 'METADATA=DRIFT', 'CURRENT_METADATA'),
            ('LOG_GET=OK', 'LOG_GET=TIMEOUT', 'CURRENT_LOG_GET'),
        )
        for old, new, reason in cases:
            with self.subTest(reason=reason):
                self.assertEqual(parser.parse_record(changed(11, old, new)), (None, reason))
        first = changed(11, 'FUNCTION_GET=OK', 'FUNCTION_GET=SENSITIVE')
        conflicting = first.decode().replace('BINDING=EXACT', 'BINDING=SENSITIVE', 1).encode()
        self.assertEqual(parser.parse_record(conflicting), (None, 'CURRENT_FUNCTION_GET'))

    def test_launcher_is_fresh_evidence_only_and_fixed_output(self):
        parser_data = (ROOT / 'tools/package8-step2-output-parser-r6.py').read_bytes()
        source = (ROOT / 'tools/package8-step2-evidence-recovery-launcher-r6.py').read_text()
        self.assertEqual(recovery.PARSER_PIN, (len(parser_data), hashlib.sha256(parser_data).hexdigest()))
        for path in PATHS:
            self.assertIn(path, COMMAND.read_text())
        self.assertIn('.pal-p8-step2-7f1f592-r2', source)
        for forbidden in ('gcloud', 'firebase', 'urllib', 'requests', 'subprocess', 'deploy --only'):
            self.assertNotIn(forbidden, source.lower())
        out = io.StringIO()
        invalid = changed(0, 'STATE=FAILED', 'STATE=SENSITIVE')
        with patch.object(recovery, 'stable_file', side_effect=[parser_data, parser_data]), patch.object(
                recovery, 'absent'), patch.object(recovery, 'preserved_diagnostic', return_value=invalid), patch.object(
                recovery, 'write_new'), patch.object(recovery, 'create_recovery_root'), patch.object(
                recovery, 'record'), contextlib.redirect_stdout(out):
            self.assertEqual(recovery.main([]), 1)
        self.assertEqual(out.getvalue(), 'P8_STEP2_R6_FAIL|REASON=HISTORICAL_STATE\n')
        self.assertNotIn('SENSITIVE', out.getvalue())
        out = io.StringIO()
        with patch.object(recovery, 'stable_file', side_effect=[parser_data, parser_data]), patch.object(
                recovery, 'absent'), patch.object(recovery, 'preserved_diagnostic', return_value=evidence()), patch.object(
                recovery, 'write_new'), patch.object(recovery, 'create_recovery_root'), patch.object(
                recovery, 'record'), contextlib.redirect_stdout(out):
            self.assertEqual(recovery.main([]), 0)
        self.assertEqual(out.getvalue(), 'P8_STEP2_R6_PASS\nP8_STEP2_R6_CAUSE=DEPENDENCY_ENGINE\nP8_STEP2_R6_EXIT=0\n')

    def test_preflight_is_one_line_paste_safe_absence_only(self):
        data = COMMAND.read_bytes()
        self.assertTrue(data.endswith(b'\n'))
        self.assertNotIn(b'\r', data)
        self.assertNotIn(b'\\', data)
        self.assertNotIn(b'${', data)
        text = data.decode('ascii')
        self.assertEqual(text.count('\n'), 1)
        self.assertIsNotNone(re.fullmatch(r'[^\\\r\n]+\n', text))
        for path in PATHS:
            self.assertEqual(text.count(path), 2)
        for forbidden in ('gcloud', 'firebase', 'python', 'curl', 'wget', 'rm ', 'mv ', 'cp ', 'mkdir ', '>'):
            self.assertNotIn(forbidden, text.lower())


if __name__ == '__main__':
    unittest.main()
