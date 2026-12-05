import hashlib
import json
from pathlib import Path
import re
import tarfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / 'output' / 'package8-disabled-ed7ca0f' / 'source.tgz'
MANIFEST = ROOT / 'PAL_CONTROL' / 'PACKAGE_8_DISABLED_SOURCE_MANIFEST.json'
FUNCTIONS = ROOT / 'functions-employee-link'


def relative_requires(path):
    text = path.read_text(encoding='utf-8')
    return re.findall(r"require\(['\"](\./[^'\"]+)['\"]\)", text)


def current_require_closure():
    pending = [FUNCTIONS / 'index.js']
    observed = set()
    while pending:
        path = pending.pop()
        relative = path.relative_to(ROOT).as_posix()
        if relative in observed:
            continue
        observed.add(relative)
        for request in relative_requires(path):
            target = (path.parent / request).with_suffix('.js')
            if not target.is_file():
                raise AssertionError(f'missing relative module: {request}')
            pending.append(target)
    return observed


class Package8BuildSourceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST.read_text(encoding='utf-8'))
        cls.package = json.loads((FUNCTIONS / 'package.json').read_text(encoding='utf-8'))
        cls.lock = (FUNCTIONS / 'pnpm-lock.yaml').read_text(encoding='utf-8')
        cls.workspace = (FUNCTIONS / 'pnpm-workspace.yaml').read_text(encoding='utf-8')

    def test_frozen_archive_and_manifest_are_exact_and_internally_complete(self):
        body = ARCHIVE.read_bytes()
        self.assertEqual(len(body), self.manifest['archiveBytes'])
        self.assertEqual(hashlib.sha256(body).hexdigest(), self.manifest['archiveSha256'])
        expected = {item['path']: item for item in self.manifest['files']}
        with tarfile.open(ARCHIVE, 'r:gz') as archive:
            members = archive.getmembers()
            self.assertEqual(len(members), 14)
            self.assertEqual({item.name for item in members}, set(expected))
            for member in members:
                self.assertTrue(member.isfile())
                data = archive.extractfile(member).read()
                self.assertEqual(len(data), expected[member.name]['bytes'])
                self.assertEqual(hashlib.sha256(data).hexdigest(), expected[member.name]['sha256'])

    def test_package_lock_workspace_and_framework_contract_match(self):
        expected = {item['path']: item for item in self.manifest['files']}
        with tarfile.open(ARCHIVE, 'r:gz') as archive:
            historical = json.loads(archive.extractfile(
                'functions-employee-link/package.json').read().decode('utf-8'))
            historical_lock = archive.extractfile('functions-employee-link/pnpm-lock.yaml').read().decode('utf-8')
            historical_workspace = archive.extractfile('functions-employee-link/pnpm-workspace.yaml').read().decode('utf-8')
        self.assertEqual(historical['engines'], {'node': '22'})
        self.assertNotIn('packageManager', historical)
        self.assertNotIn('devDependencies', historical)
        self.assertEqual(historical['dependencies'], {
            '@google-cloud/functions-framework': '5.0.5',
            'firebase-admin': '12.7.0',
            'firebase-functions': '6.6.0',
        })
        self.assertEqual(expected['functions-employee-link/package.json']['bytes'], 353)
        self.assertEqual(expected['functions-employee-link/package.json']['sha256'],
                         '3b4a250bd93bb5914bae98787c229db748282018f7965ea90935e0391936f4ff')
        self.assertTrue(historical_lock.startswith("lockfileVersion: '9.0'\n"))
        for name, version in historical['dependencies'].items():
            quoted = re.escape(f"      '{name}':")
            plain = re.escape(f'      {name}:')
            pattern = rf'(?:{quoted}|{plain})\n        specifier: {re.escape(version)}\n        version: '
            self.assertRegex(historical_lock, pattern)
        self.assertIn("  '@google-cloud/functions-framework@5.0.5':", historical_lock)
        for line in ('  qs: 6.16.0', '  uuid: 11.1.1'):
            self.assertIn(line, historical_lock)
            self.assertIn(line, historical_workspace)

    def test_current_package_manager_version_is_pinned(self):
        self.assertEqual(self.package['engines'], {'node': '22', 'pnpm': '11.19.0'})
        self.assertNotIn('packageManager', self.package)
        self.assertNotIn('pnpm-version', self.workspace)

    def test_current_entrypoint_closure_exceeds_frozen_archive(self):
        closure = current_require_closure()
        frozen = {item['path'] for item in self.manifest['files']}
        missing = closure - frozen
        self.assertEqual(missing, {
            'functions-employee-link/different-approver-provider.js',
            'functions-employee-link/firebase-admin-compat.js',
            'functions-employee-link/privileged-auth-policy.js',
            'functions-employee-link/two-person-approval-policy.js',
        })


if __name__ == '__main__':
    unittest.main()
