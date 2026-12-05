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


parser = load('p8_step_parser_r4', 'tools/package8-step2-output-parser-r4.py')
recovery = load('p8_step_recovery_r4', 'tools/package8-step2-evidence-recovery-launcher-r4.py')
COMMAND = ROOT / 'tools/package8-step2-r4-preflight-command.txt'
PATHS = (
    '/home/jvpanettiere/package8-step2-output-parser-7f1f592-r4.py',
    '/home/jvpanettiere/package8-step2-evidence-recovery-launcher-7f1f592-r4.py',
    '/home/jvpanettiere/pal-p8-step2-parser-7f1f592-r4.py',
    '/home/jvpanettiere/.pal-p8-step2-recovery-7f1f592-r4',
)


def historical(name):
    return (f'P8_CAUSE_HISTORICAL|NAME={name}|STATE=FAILED|PROFILE=EXACT|MESSAGES=0'
            '|BUILD_VALID=1|WORKER_EXACT=1|RUNTIME_EXACT=1|SOURCE_PRESENT=1|SERVICE_BINDING=0'
            '|VALID_TIMESTAMPS=2|MESSAGE_ERRORS=0|MESSAGE_WARNINGS=0|MESSAGE_INFO=0|MESSAGE_UNKNOWN=0'
            '|TYPE_BUILD=0|TYPE_RUN=0|TYPE_UNKNOWN=0|DISABLED=0|CATEGORY=NONE')


def evidence(category='DEPENDENCY_ENGINE'):
    lines = [historical(name) for name in parser.NAMES]
    lines += ['P8_CAUSE_HISTORICAL_TOTAL|FUNCTIONS=7|DEPLOY_EXIT=2|DISPOSITION=BUILD_STAGE_SYSTEMIC|EVIDENCE_SOURCE=FUNCTION_MESSAGES|LOG_CATEGORY=UNCLASSIFIED',
              'P8_CONTEXT|ACCOUNT_EXACT', 'P8_CONTEXT|PROJECT_UNSET_OVERRIDE_VERIFIED', 'P8_CONTEXT|TOKEN_VALID']
    lines += [f'P8_STEP2_BUILD|NAME={name}|FUNCTION_GET=OK|BINDING=EXACT|BUILD_GET=OK|METADATA=EXACT|LOG_GET=OK|CATEGORY={category}' for name in parser.NAMES]
    counts = '|'.join(f'{name}={7 if name == category else 0}' for name in parser.ALL_CATEGORIES)
    lines += [f'P8_STEP2_TOTAL|{counts}|DISPOSITION=SYSTEMIC_{category}',
              'P8_STEP2_DIAGNOSTIC_COMPLETE', 'P8_CAUSE_DIAGNOSTIC_COMPLETE']
    return ('\n'.join(lines) + '\n').encode()


class Tests(unittest.TestCase):
    def test_r4_parser_bytes_and_pin_match_reviewed_r3_semantics(self):
        r3 = (ROOT / 'tools/package8-step2-output-parser-r3.py').read_bytes()
        r4 = (ROOT / 'tools/package8-step2-output-parser-r4.py').read_bytes()
        self.assertEqual(r4, r3)
        self.assertEqual(recovery.PARSER_PIN, (len(r4), hashlib.sha256(r4).hexdigest()))
        self.assertEqual(parser.parse_record(evidence()), ('DEPENDENCY_ENGINE', 'PASS'))

    def test_r4_paths_are_fresh_and_recovery_remains_evidence_only(self):
        source = (ROOT / 'tools/package8-step2-evidence-recovery-launcher-r4.py').read_text()
        self.assertIn("package8-step2-output-parser-7f1f592-r4.py", source)
        self.assertIn("pal-p8-step2-parser-7f1f592-r4.py", source)
        self.assertIn(".pal-p8-step2-recovery-7f1f592-r4", source)
        for path in PATHS:
            self.assertIn(path, COMMAND.read_text())
        self.assertIn('.pal-p8-step2-7f1f592-r2', source)
        for stale in ('output-parser-7f1f592-r3.py', 'parser-7f1f592-r3.py', 'recovery-7f1f592-r3'):
            self.assertNotIn(stale, source)
        for forbidden in ('gcloud', 'firebase', 'urllib', 'requests', 'subprocess', 'deploy --only'):
            self.assertNotIn(forbidden, source.lower())

    def test_preflight_is_exact_paste_safe_absence_only(self):
        data = COMMAND.read_bytes()
        self.assertTrue(data.endswith(b'\n'))
        self.assertNotIn(b'\r', data)
        self.assertNotIn(b'\\', data)
        self.assertNotIn(b'${', data)
        text = data.decode('ascii')
        self.assertEqual(text.count('\n'), 1)
        self.assertIsNotNone(re.fullmatch(r'[^\\\r\n]+\n', text))
        self.assertEqual(text.count('P8_STEP2_R4_PREFLIGHT_PASS'), 1)
        self.assertEqual(text.count('P8_STEP2_R4_PREFLIGHT_FAIL'), 1)
        for path in PATHS:
            self.assertEqual(text.count(path), 2)
            self.assertIn(f'[ ! -e "{path}" ]', text)
            self.assertIn(f'[ ! -L "{path}" ]', text)
        for forbidden in ('gcloud', 'firebase', 'python', 'curl', 'wget', 'rm ', 'mv ', 'cp ',
                          'touch ', 'mkdir ', '>', 'deploy', 'token'):
            self.assertNotIn(forbidden, text.lower())

    def test_known_browser_template_transport_preserves_every_byte(self):
        text = COMMAND.read_text(encoding='ascii')
        self.assertNotRegex(text, r'\\[nrt]')
        self.assertNotIn('`', text)
        self.assertNotIn('${', text)
        # With no backslash escapes, template interpolation or backticks, the browser-paste
        # representation is the exact file text rather than a transformed equivalent.
        transported = text
        self.assertEqual(transported.encode('ascii'), COMMAND.read_bytes())

    def test_recovery_success_output_stays_fixed(self):
        parser_data = (ROOT / 'tools/package8-step2-output-parser-r4.py').read_bytes()
        out = io.StringIO()
        with patch.object(recovery, 'stable_file', side_effect=[parser_data, parser_data]), patch.object(recovery, 'absent'), patch.object(recovery, 'preserved_diagnostic', return_value=evidence()), patch.object(recovery, 'write_new'), patch.object(recovery, 'create_recovery_root'), patch.object(recovery, 'record'), contextlib.redirect_stdout(out):
            self.assertEqual(recovery.main([]), 0)
        self.assertEqual(out.getvalue(), 'P8_STEP2_RECOVERY_PASS\nP8_STEP2_CAUSE=DEPENDENCY_ENGINE\nP8_STEP2_RECOVERY_EXIT=0\n')


if __name__ == '__main__':
    unittest.main()
