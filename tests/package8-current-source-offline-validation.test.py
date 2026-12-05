import importlib.util
import io
import json
from pathlib import Path
import tarfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools' / 'package8-current-source-offline-validation.py'
spec = importlib.util.spec_from_file_location('offline_validation', SCRIPT)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class OfflineValidationPreparationTests(unittest.TestCase):
    def test_exact_existing_tool_and_source_provenance(self):
        self.assertEqual(len(m.read_pinned(m.PYTHON, m.PYTHON_PIN)), m.PYTHON_PIN[0])
        self.assertEqual(len(m.read_pinned(m.NODE, m.NODE_PIN, m.NODE_RESOLVED)), m.NODE_PIN[0])
        source, manifest = m.source_values()
        self.assertEqual(len(source), 18)
        self.assertEqual(tuple(manifest['callableExports']), m.EXPECTED_EXPORTS)

    def test_portable_pnpm_archive_has_exact_full_manifest(self):
        values = m.pnpm_values()
        self.assertEqual(len(values), 891)
        self.assertEqual((len(values['bin/pnpm.mjs']), m.sha(values['bin/pnpm.mjs'])), m.PNPM_ENTRY_PIN)
        self.assertEqual((len(values['dist/pnpm.mjs']), m.sha(values['dist/pnpm.mjs'])), m.PNPM_BUNDLE_PIN)
        package = json.loads(values['package.json'])
        self.assertEqual(package['version'], '11.19.0')
        self.assertNotIn('os', package)

    def test_archive_validator_rejects_traversal_links_duplicates_and_unknown(self):
        expected = {'ok.txt': {'size': 2, 'sha256': m.sha(b'ok')}}
        cases = []
        for name, kind in (('package/../escape', 'file'), ('package/unknown', 'file'),
                           ('package/a//b', 'file'), ('package/CON.txt', 'file'),
                           ('package/trailing. ', 'file'), ('package/ok.txt', 'link')):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
                item = tarfile.TarInfo(name)
                if kind == 'link':
                    item.type = tarfile.SYMTYPE
                    item.linkname = 'target'
                    archive.addfile(item)
                else:
                    item.size = 2
                    archive.addfile(item, io.BytesIO(b'ok'))
            cases.append(buffer.getvalue())
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
            for _ in range(2):
                item = tarfile.TarInfo('package/ok.txt'); item.size = 2
                archive.addfile(item, io.BytesIO(b'ok'))
        cases.append(buffer.getvalue())
        for body in cases:
            with self.assertRaises(ValueError):
                m.validated_files(body, 'package/', expected)

    def test_readonly_link_tree_inventory_proves_fixed_copies_absent(self):
        counts, digest = m.link_tree_inventory()
        self.assertEqual(counts, {
            '@google-cloud/functions-framework': 0,
            'firebase-admin': 0,
            'firebase-functions': 0,
        })
        self.assertRegex(digest, r'^[0-9a-f]{64}$')

    def test_current_boundary_has_no_process_install_discovery_or_write(self):
        source = SCRIPT.read_text(encoding='utf-8')
        for forbidden in ('subprocess', 'Popen', 'npm install', "'install'", 'firebase deploy',
                          'gcloud ', 'Invoke-WebRequest', 'requests.', 'urllib.', '.mkdir(',
                          '.write_bytes(', '.write_text(', '.unlink(', 'rmtree('):
            self.assertNotIn(forbidden, source)
        self.assertIn('P8_CURRENT_SOURCE_LINK_TREE_SEED_REQUIRED', source)


if __name__ == '__main__':
    unittest.main()
