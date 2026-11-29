import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('rulescheck', Path(__file__).resolve().parents[1] / 'tools/package8-active-rules-predeploy.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class RulePreflightTests(unittest.TestCase):
    def run_case(self, wrong_release=False, wrong_source=False):
        data = b'synthetic rules'
        calls = []
        names = [m.PREFIX + '/rulesets/' + value for value in m.EXPECTED_IDS]
        def get(opener, name, token):
            calls.append(name)
            self.assertEqual(token, 'a' * 30)
            if name in m.RELEASES:
                i = m.RELEASES.index(name)
                return {'name': name, 'rulesetName': names[i] + ('wrong' if wrong_release else '')}
            i = names.index(name)
            return {'name': name, 'source': {'files': [{'name': m.KINDS[i].lower() + '.rules', 'content': 'wrong' if wrong_source else data.decode()}]}}
        output = io.StringIO()
        with patch.object(m.sys, 'argv', ['check']), patch.dict(m.os.environ, {'CLOUDSDK_CORE_PROJECT': m.PROJECT}), \
             patch.object(m, 'bounded_gcloud', side_effect=[(m.ACCOUNT + '\n').encode(), b'a' * 30 + b'\n']), \
             patch.object(m, 'get_json', side_effect=get), patch.object(m, 'EXPECTED_SIZES', (len(data), len(data))), \
             patch.object(m, 'EXPECTED', (hashlib.sha256(data).hexdigest(),) * 2), contextlib.redirect_stdout(output):
            result = m.main()
        return result, output.getvalue(), calls

    def test_four_exact_reads_pass_with_no_source_or_token_output(self):
        result, output, calls = self.run_case()
        self.assertEqual(result, 0)
        self.assertEqual(output, 'P8_ACTIVE_RULES_BASELINE_PASS\n')
        self.assertEqual(calls, list(m.RELEASES) + [m.PREFIX + '/rulesets/' + value for value in m.EXPECTED_IDS])

    def test_changed_release_stops_before_source_reads(self):
        result, output, calls = self.run_case(wrong_release=True)
        self.assertEqual(result, 1)
        self.assertEqual(output, 'P8_ACTIVE_RULES_BASELINE_STOP\n')
        self.assertEqual(len(calls), 2)

    def test_changed_source_stops_before_credit(self):
        result, output, calls = self.run_case(wrong_source=True)
        self.assertEqual(result, 1)
        self.assertEqual(output, 'P8_ACTIVE_RULES_BASELINE_STOP\n')
        self.assertEqual(len(calls), 3)

if __name__ == '__main__':
    unittest.main()
