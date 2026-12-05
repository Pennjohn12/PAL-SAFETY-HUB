"""Offline tests for read-only file diagnosis. No tools or remote files read."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('tool_files', ROOT / 'tools/package8-sdk14-tool-files.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


class Tests(unittest.TestCase):
    def test_exact_pins_extracted_as_data_not_executed(self):
        raw = (ROOT / 'tools/package8-private-readiness.py').read_bytes()
        self.assertEqual(m.pins(raw), json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_FIREBASE_15_28_1_MANIFEST.json').read_text())['files'])
        with self.assertRaises(ValueError): m.pins(raw + b'\n')

    def test_independent_mismatch_classification(self):
        raw = b'synthetic'
        expected = {'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
        good = SimpleNamespace(st_uid=42, st_mode=0o100755)
        self.assertTrue(all(m.classify(good, raw, expected, 42).values()))
        cases = [(SimpleNamespace(st_uid=99, st_mode=0o100755), raw, 'ownerAllowed'),
                 (SimpleNamespace(st_uid=42, st_mode=0o100775), raw, 'notGroupWorldWritable'),
                 (good, raw + b'x', 'sizeMatches'), (good, b'Synthetic', 'hashMatches')]
        for info, body, field in cases:
            self.assertFalse(m.classify(info, body, expected, 42)[field])

    def test_version_output_does_not_echo_sensitive_or_arbitrary_data(self):
        self.assertEqual(m.package_version(b'{"name":"firebase-tools","version":"15.28.1","token":"secret"}'), '15.28.1')
        for raw in (b'invalid secret', b'{}', b'{"name":"other","version":"15.28.1"}', b'{"name":"firebase-tools","version":"secret/path"}'):
            self.assertEqual(m.package_version(raw), 'UNREPORTED')

    def test_main_reads_all_fixed_paths_once_and_contains_errors(self):
        helper = (ROOT / 'tools/package8-private-readiness.py').read_bytes()
        requested = []
        def read(path, cap):
            requested.append(path)
            if path == m.HELPER: return SimpleNamespace(st_uid=42, st_mode=0o100600), helper
            if path == m.CLI / m.CLI_NAMES[0]: raise FileNotFoundError('secret/path')
            raise ValueError('secret token email path')
        out = io.StringIO()
        with patch.object(m.sys, 'argv', ['diag', '--inspect-existing-files-only']), patch.object(m, 'directory'), patch.object(m, 'read_regular', side_effect=read), patch.object(m.os, 'getuid', return_value=42, create=True), patch.object(Path, 'resolve', side_effect=ValueError('sensitive')), contextlib.redirect_stdout(out):
            self.assertEqual(m.main(), 1)
        self.assertEqual(requested, [m.HELPER, *[m.CLI / n for n in m.CLI_NAMES]])
        self.assertIn('P8_TOOL_FILE|CLI_1|ABSENT', out.getvalue())
        self.assertEqual(out.getvalue().count('P8_TOOL_FILE|'), 11)
        self.assertEqual(out.getvalue().count('P8_TOOL_METADATA|'), 4)
        self.assertIn('MISMATCHES=15', out.getvalue())
        self.assertNotIn('secret', out.getvalue())
        self.assertNotIn('sensitive', out.getvalue())
        self.assertNotIn('subprocess', (ROOT / 'tools/package8-sdk14-tool-files.py').read_text().split('import ast', 1)[1])


if __name__ == '__main__': unittest.main()
