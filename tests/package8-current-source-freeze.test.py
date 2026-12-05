import importlib.util
import io
import json
from pathlib import Path
import tarfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools' / 'package8-freeze-current-disabled-source.py'
ARCHIVE = ROOT / 'output' / 'package8-disabled-4886cde' / 'source.tgz'
MANIFEST = ROOT / 'PAL_CONTROL' / 'PACKAGE_8_DISABLED_CURRENT_SOURCE_MANIFEST.json'
spec = importlib.util.spec_from_file_location('freeze_current', SCRIPT)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class CurrentSourceFreezeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # This suite certifies the immutable 4886cde archive, not today's SDK adoption.
        cls.values = {name: m.git_bytes(name) for name in m.FILES}

    def test_exact_source_contract_and_seven_exports(self):
        javascript, external, exports = m.validate_metadata(self.values)
        self.assertEqual(set(javascript), set(m.EXPECTED_JS))
        self.assertEqual(set(external), set(m.EXPECTED_EXTERNAL))
        self.assertEqual(exports, m.EXPECTED_EXPORTS)
        package = json.loads(self.values['functions-employee-link/package.json'])
        self.assertEqual(package['engines'], {'node': '22', 'pnpm': '11.19.0'})

    def test_archive_is_deterministic_regular_and_exact(self):
        first = m.archive(self.values)
        self.assertEqual(first, m.archive(dict(reversed(tuple(self.values.items())))))
        with tarfile.open(fileobj=io.BytesIO(first), mode='r:gz') as archive:
            members = archive.getmembers()
            self.assertEqual([item.name for item in members], list(m.FILES))
            self.assertEqual(len(members), 18)
            for item in members:
                self.assertTrue(item.isfile())
                self.assertFalse(item.issym() or item.islnk())
                self.assertEqual((item.mode, item.uid, item.gid, item.mtime), (0o600, 0, 0, 0))
                self.assertEqual(archive.extractfile(item).read(), self.values[item.name])

    def test_generated_archive_and_manifest_match_current_checkpoint(self):
        payload = ARCHIVE.read_bytes()
        manifest = json.loads(MANIFEST.read_text(encoding='utf-8'))
        self.assertEqual(payload, m.archive(self.values))
        self.assertEqual(manifest, m.build_manifest(self.values, payload))
        self.assertEqual(len(payload), 47520)
        self.assertEqual(m.sha(payload), '0a266214c79599a0ee6ac239f6b45905bd3a60d60a6b751b0cb734389a666344')
        self.assertEqual(len(manifest['files']), 18)

    def test_dynamic_unresolved_escaping_import_and_allowlist_drift_fail(self):
        index_name = 'functions-employee-link/index.js'
        mutations = (
            b"\nrequire(name);\n",
            b"\nrequire('./missing');\n",
            b"\nrequire('../escape');\n",
            b"\nimport('./activation-mode.js');\n",
            b"\nrequire('unapproved-package');\n",
        )
        for suffix in mutations:
            with self.subTest(suffix=suffix):
                values = dict(self.values)
                values[index_name] += suffix
                with self.assertRaises(ValueError):
                    m.scan_contract(values)

    def test_export_and_closure_drift_fail(self):
        values = dict(self.values)
        name = 'functions-employee-link/index.js'
        values[name] = values[name].replace(
            b"exports.approveEmployeeLinkV1 = callable('approveEmployeeLinkV1');",
            b"exports.approveEmployeeLinkV1 = callable('wrongName');")
        with self.assertRaises(ValueError):
            m.scan_contract(values)
        values = dict(self.values)
        del values['functions-employee-link/two-person-approval-policy.js']
        with self.assertRaises(ValueError):
            m.scan_contract(values)

    def test_extra_demo_node_modules_credentials_traversal_and_missing_fail(self):
        for name in ('../escape', 'node_modules/x', 'functions-employee-link/.env.demo', 'credentials.json'):
            with self.subTest(name=name):
                values = dict(self.values)
                values[name] = b'forbidden'
                with self.assertRaises(ValueError):
                    m.archive(values)
        values = dict(self.values)
        del values[m.FILES[0]]
        with self.assertRaises(ValueError):
            m.archive(values)


if __name__ == '__main__':
    unittest.main()
