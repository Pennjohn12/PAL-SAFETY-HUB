import importlib.util
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[1] / 'tools/package8-first-update-failure-review.py'
spec = importlib.util.spec_from_file_location('failure_review', PATH)
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)


class DiagnosisTests(unittest.TestCase):
    def test_fixed_hints_do_not_echo_messages(self):
        out = review.hints('Permission storage.objects.get denied to secret@example.invalid token-secret')
        self.assertIn('PERMISSION', out['categories'])
        self.assertEqual(out['permissionsMentioned'], ['storage.objects.get'])
        self.assertNotIn('secret', str(out))
        self.assertEqual(review.hints('unclassified private content')['categories'], [])

    def test_build_scope(self):
        good = 'projects/pal-safety-hub-staging/locations/us-central1/builds/abc-123'
        self.assertEqual(review.build_name(good), good)
        self.assertEqual(review.build_name(good.replace('pal-safety-hub-staging', '353920863212')), good)
        for bad in (good.replace('staging', 'production'), good + '/extra', good.replace('us-central1', 'us-east1'), None):
            with self.assertRaises(ValueError):
                review.build_name(bad)

    def test_unknown_enum_and_message_bounds(self):
        self.assertEqual(review.selected('secret', ('FAILED',)), 'UNRECOGNIZED')
        for bad in (None, {}, 'x' * 65537):
            with self.assertRaises(ValueError):
                review.hints(bad)

    def test_closed_read_only_surface(self):
        source = PATH.read_text()
        self.assertIn("record['httpGets'] < 3", source)
        self.assertIn("record['cli'] < 3", source)
        self.assertIn("os.O_EXCL | os.O_NOFOLLOW", source)
        self.assertIn("'GET')", source)
        for prohibited in ("'PATCH'", "'POST'", "'PUT'", 'unlink(', 'rmtree(', 'logging.googleapis.com', 'print-access-token\', \'--impersonate'):
            self.assertNotIn(prohibited, source)


if __name__ == '__main__':
    unittest.main()
