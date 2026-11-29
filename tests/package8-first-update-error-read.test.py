import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]

def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

load('p8_review_base', 'package8-first-update-failure-review.py')
reader = load('error_reader', 'package8-first-update-error-read.py')

class ErrorReadTests(unittest.TestCase):
    def test_technical_message_preserved(self):
        text = 'Build failed: pnpm 11.19.0 dependency lockfile mismatch: ERR_PNPM_OUTDATED_LOCKFILE'
        self.assertEqual(reader.redact(text, 'private-token'), (text, False))

    def test_secrets_redacted(self):
        text = 'private-token Bearer abc user@example.com https://example.com/?token=abc access_token=abc ya29.abc123 eyJabc.def.ghi'
        output, _ = reader.redact(text, 'private-token')
        for secret in ('private-token', 'abc', 'user@example.com', 'https://', 'ya29.', 'eyJ'):
            self.assertNotIn(secret, output)

    def test_bound_and_types(self):
        self.assertEqual(reader.redact('x' * 9000, None), ('x' * 8192, True))
        for value in (None, {}, 'x' * 65537):
            with self.assertRaises(ValueError):
                reader.redact(value, None)

    def test_one_get_no_mutation(self):
        source = (ROOT / 'tools/package8-first-update-error-read.py').read_text()
        self.assertEqual(source.count('upload.http_once('), 1)
        self.assertIn("'/v2/' + base.OPERATION", source)
        self.assertIn("'GET')", source)
        self.assertIn('os.O_EXCL', source)
        self.assertNotIn("'PATCH'", source)
        self.assertNotIn('base.main(', source)

if __name__ == '__main__':
    unittest.main()
