import hashlib
import importlib.util
from pathlib import Path
import sqlite3
import unittest

path = Path(__file__).resolve().parents[1] / 'tools/package8-sdk-store-content-diagnostic.py'
spec = importlib.util.spec_from_file_location('store_diagnostic', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ContentDiagnosticTests(unittest.TestCase):
    def test_valid_exec_and_regular_hashes_and_corruption(self):
        body = b'synthetic fixture'
        digest = hashlib.sha512(body).hexdigest()
        for suffix in ('', '-exec'):
            self.assertTrue(module.content_matches(digest[:2], digest[2:] + suffix, body))
            self.assertFalse(module.content_matches(digest[:2], digest[2:] + suffix, b'changed'))

    def test_shapes_and_scope_fail_closed_without_writes(self):
        for prefix, leaf in [('..', 'a' * 126), ('aa', '../escape'), ('aa', 'a' * 126 + '-other'),
                             ('AA', 'a' * 126), ('a', 'a' * 126)]:
            with self.assertRaises(ValueError):
                module.content_matches(prefix, leaf, b'fixture')
        with self.assertRaises(ValueError):
            module.inspect_store(Path('unapproved'))

    def test_index_fixed_target_count_and_readonly_mode(self):
        with sqlite3.connect(':memory:') as connection:
            connection.execute('CREATE TABLE package_index (key TEXT, data BLOB)')
            connection.execute('INSERT INTO package_index VALUES (?, ?)',
                               ('sha512-synthetic\tfirebase-functions@7.4.0', b'fixture'))
            connection.commit()
            self.assertEqual(module.index_summary(connection), {'rows': 1, 'targetRows': 1})
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute('DELETE FROM package_index')


if __name__ == '__main__':
    unittest.main()
