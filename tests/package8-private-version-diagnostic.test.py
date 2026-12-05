import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import Mock

spec=importlib.util.spec_from_file_location('version_diagnostic',Path(__file__).resolve().parents[1]/'tools/package8-private-version-diagnostic.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def test_exact_version_calls_and_tree_checks(self):
        run=Mock(side_effect=[b'v22.23.2\n',b'15.27.0\n',b'11.19.0\n']);verify=Mock();output=io.StringIO()
        with contextlib.redirect_stdout(output):m.report({'run':run,'verify_private':verify,'tool_identity':Mock()})
        self.assertEqual(verify.call_count,2)
        self.assertEqual([call.args for call in run.call_args_list],[(['--version'],256,key) for key in ('node','firebase','pnpm')])
        self.assertIn('P8_VERSION_DIAGNOSTIC_COMPLETE',output.getvalue())
    def test_no_error_or_raw_output_leak(self):
        output=io.StringIO()
        with contextlib.redirect_stdout(output):m.report({'run':Mock(side_effect=[ValueError('secret'),b'secret',b'11.19.0\n']),'verify_private':Mock(),'tool_identity':Mock()})
        self.assertNotIn('secret',output.getvalue())
        self.assertIn('COMMAND_FAILED',output.getvalue())
        self.assertIn('OUTPUT_FORMAT_MISMATCH',output.getvalue())
    def test_tree_failure_stops_before_commands(self):
        run=Mock()
        with self.assertRaises(ValueError):m.report({'run':run,'verify_private':Mock(side_effect=ValueError())})
        run.assert_not_called()

if __name__=='__main__':unittest.main()
