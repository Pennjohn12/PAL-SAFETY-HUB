import importlib.util
import io
from pathlib import Path
import tarfile
import unittest

spec = importlib.util.spec_from_file_location('freeze', Path(__file__).resolve().parents[1] / 'tools/package8-freeze-disabled-source.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class FrozenSourceTests(unittest.TestCase):
    def test_exact_commit_bytes_and_archive_roundtrip(self):
        values = m.source_files()
        first = m.archive(values)
        self.assertEqual(first, m.archive(dict(reversed(list(values.items())))))
        with tarfile.open(fileobj=io.BytesIO(first), mode='r:gz') as source:
            self.assertEqual(source.getnames(), list(m.FILES))
            self.assertEqual(len(source.getmembers()), 14)
            for item in source:
                self.assertTrue(item.isfile())
                self.assertEqual(item.mode, 0o600)
                self.assertEqual(item.uid, 0)
                self.assertEqual(item.mtime, 0)
                self.assertEqual(source.extractfile(item).read(), values[item.name])

    def test_extra_demo_secret_node_modules_or_traversal_rejected(self):
        values = {name: b'test' for name in m.FILES}
        for name in ['../escape', 'node_modules/x', 'functions-employee-link/.env.demo', 'credentials.json']:
            with self.assertRaises(ValueError):
                m.archive({**values, name: b'forbidden'})
        del values[m.FILES[0]]
        with self.assertRaises(ValueError):
            m.archive(values)

if __name__ == '__main__':
    unittest.main()
