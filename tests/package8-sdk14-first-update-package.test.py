"""Offline packaging/decoder checks; generated Cloud Shell script is not run."""
import ast
import base64
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('package', ROOT / 'tools/package8-sdk14-first-update-package.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


class PackageTests(unittest.TestCase):
    def test_reproducible_exact_capsule_without_resending_zip(self):
        expected, payload = m.make_payload()
        self.assertEqual(m.make_payload(), (expected, payload))
        decoded = m.decode_payload(payload, expected)
        self.assertEqual(len(expected), 16); self.assertEqual(len(decoded), 15)
        self.assertNotIn('source.zip', decoded)
        for name, raw in decoded.items(): self.assertEqual(raw, (ROOT / name).read_bytes())
        raw_zip = (ROOT / 'output/package8-sdk14-upload-a42fda1/source.zip').read_bytes()
        self.assertEqual((len(raw_zip), hashlib.sha256(raw_zip).hexdigest()), expected['source.zip'])

    def test_missing_extra_traversal_content_and_invalid_encoding_denied(self):
        expected, payload = m.make_payload()
        initial = json.loads(gzip.decompress(payload))
        mutations = [lambda x: x.pop(m.RUNNER), lambda x: x.update(extra='AA=='),
                     lambda x: x.update({'../other': 'AA=='}), lambda x: x.update({m.RUNNER: 'AA=='}),
                     lambda x: x.update({m.RUNNER: '!!!!'}), lambda x: x.update({m.RUNNER: None})]
        for mutate in mutations:
            value = dict(initial); mutate(value)
            with self.assertRaises(Exception):
                m.decode_payload(gzip.compress(m.canonical(value), mtime=0), expected)
        with self.assertRaises(Exception): m.decode_payload(gzip.compress(b' ' * 524289), expected)
        with self.assertRaises(Exception): m.decode_payload(payload[:-8], expected)

    def test_duplicate_json_keys_and_noncanonical_base64_denied(self):
        expected, payload = m.make_payload()
        value = json.loads(gzip.decompress(payload))
        duplicate = m.canonical(value)[:-1] + b',"' + m.RUNNER.encode() + b'":"AA=="}'
        with self.assertRaises(Exception): m.decode_payload(gzip.compress(duplicate), expected)
        value[m.RUNNER] += '\n'
        with self.assertRaises(Exception): m.decode_payload(gzip.compress(m.canonical(value)), expected)

    def test_generated_bootstrap_binds_paths_bytes_create_only_and_no_execution(self):
        expected, payload = m.make_payload()
        script = m.bootstrap(payload, expected)
        self.assertEqual(script, m.bootstrap(payload, expected))
        compile(script, 'bootstrap', 'exec')
        self.assertLessEqual(max(map(len, script.splitlines())), 4096)
        tree = ast.parse(script)
        calls = {n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id if isinstance(n.func, ast.Name) else ''
                 for n in ast.walk(tree) if isinstance(n, ast.Call)}
        self.assertFalse(calls & {'exec', 'eval', 'Popen', 'request', 'unlink', 'rmtree', 'rmdir', 'system'})
        self.assertIn('os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW', script)
        self.assertIn('not os.path.lexists(ROOT)', script)
        self.assertIn('contents[\'source.zip\'] = checked(OLD_ZIP', script)
        self.assertIn('actual == set(EXPECTED)', script)
        self.assertIn(m.REMOTE, script); self.assertIn(m.EXISTING_ZIP, script)
        self.assertNotIn('--update-first-disabled-once', script)
        self.assertNotIn('print-access-token', script)
        self.assertIn('executed=False', script)


if __name__ == '__main__': unittest.main()
