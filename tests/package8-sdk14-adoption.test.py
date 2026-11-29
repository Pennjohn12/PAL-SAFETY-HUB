"""Offline read-only certification of the new archive; no generator main execution."""
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / 'output/package8-sdk14-disabled-4cc931d'
CURRENT_DEPENDENCY_PATCH_PINS = {
    'pnpm-workspace.yaml': 'f7f8cecd461c9a1150b6dd1e13020daa8b0d786d45e01eb19803d498e29c567d',
    'pnpm-lock.yaml': 'cbf1501b370898767dc0e7178d7f46f5ecb62a4be96d1dcd3679c1460ec0d7ef',
}
spec = importlib.util.spec_from_file_location('sdk14_freeze', ROOT / 'tools/package8-freeze-sdk14-source.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Sdk14Adoption(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((DEST / 'manifest.json').read_text(encoding='utf-8'))
        cls.payload = (DEST / 'source.tgz').read_bytes()

    def test_exact_archive_and_member_bytes(self):
        self.assertEqual(len(self.payload), 46578)
        self.assertEqual(m.digest(self.payload), 'e8f065697bb00ffcbd649d569a7d2b449eaca063401c5ede1b8bf0fc7c243a22')
        self.assertEqual(self.manifest['archiveSha256'], m.digest(self.payload))
        self.assertEqual(self.manifest['sourceCommit'], m.SOURCE)
        expected = self.manifest['files']
        self.assertEqual(len(expected), 18)
        self.assertEqual(len({item['path'] for item in expected}), 18)
        with tarfile.open(fileobj=io.BytesIO(self.payload), mode='r:gz') as archive:
            self.assertEqual(archive.getnames(), [item['path'] for item in expected])
            for member, entry in zip(archive, expected):
                self.assertTrue(member.isfile())
                self.assertEqual((member.mode, member.uid, member.gid, member.mtime), (0o600, 0, 0, 0))
                self.assertNotIn('..', Path(member.name).parts)
                self.assertNotIn('node_modules', Path(member.name).parts)
                body = archive.extractfile(member).read()
                self.assertEqual(len(body), entry['bytes'])
                self.assertEqual(m.digest(body), entry['sha256'])
                if member.name == 'functions-employee-link/pnpm-workspace.yaml':
                    # Historical audit/archive remains immutable. The current deny-only
                    # successor is separately exercised by package8-script-policy tests.
                    self.assertEqual(m.digest(body), m.PINS['pnpm-workspace.yaml'])
                    self.assertEqual(m.digest((ROOT / member.name).read_bytes()), CURRENT_WORKSPACE_SHA)
                else:
                    self.assertEqual(body, (ROOT / member.name).read_bytes())

    def test_exact_adopted_dependencies_and_integrity(self):
        for name, pin in m.PINS.items():
            expected = CURRENT_DEPENDENCY_PATCH_PINS.get(name, pin)
            self.assertEqual(m.digest((ROOT / 'functions-employee-link' / name).read_bytes()), expected)
        package = json.loads((ROOT / 'functions-employee-link/package.json').read_text())
        self.assertEqual(package['dependencies'], {'@google-cloud/functions-framework': '5.0.5', 'firebase-admin': '14.5.0', 'firebase-functions': '7.4.0'})
        self.assertEqual(package['engines'], {'node': '22', 'pnpm': '11.19.0'})
        lock = (ROOT / 'functions-employee-link/pnpm-lock.yaml').read_text()
        self.assertNotIn('node-forge', lock)
        self.assertNotIn('tarball:', lock)
        self.assertEqual(lock.count('integrity: sha512-'), 287)
        receipt = json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_SDK14_PROBE_2026_10_14.json').read_text())
        self.assertEqual(receipt['candidate']['packageSha256'], m.PINS['package.json'])
        self.assertEqual(receipt['candidate']['lockSha256'], m.PINS['pnpm-lock.yaml'])
        self.assertEqual(receipt['candidate']['workspaceSha256'], m.PINS['pnpm-workspace.yaml'])

    def test_deterministic_container_and_closed_import_set(self):
        raw = gzip.decompress(self.payload)
        compressed = io.BytesIO()
        with gzip.GzipFile(filename='', mode='wb', fileobj=compressed, mtime=0, compresslevel=9) as out:
            out.write(raw)
        self.assertEqual(compressed.getvalue(), self.payload)
        spec = importlib.util.spec_from_file_location('historical_contract', ROOT / 'tools/package8-freeze-current-disabled-source.py')
        contract = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(contract)
        values = {name: (ROOT / name).read_bytes() for name in contract.FILES}
        js, external, exports = contract.scan_contract(values)
        self.assertEqual(list(js), self.manifest['javascriptClosure'])
        self.assertEqual(list(external), self.manifest['externalRequires'])
        self.assertEqual(list(exports), self.manifest['callableExports'])
        self.assertEqual(len(exports), 7)
        with self.assertRaises(ValueError):
            contract.scan_contract({**values, 'functions-employee-link/index.js': values['functions-employee-link/index.js'] + b"\nrequire('../escape');"})


if __name__ == '__main__':
    unittest.main()
