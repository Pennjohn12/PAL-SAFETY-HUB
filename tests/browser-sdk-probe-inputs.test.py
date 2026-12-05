"""Dependency-free models, NOT pnpm resolution/install or SDK compatibility."""
import importlib.util
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import json

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('browser_probe_inputs', ROOT / 'tools/package8-browser-sdk-probe-inputs.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def modeled_lock():
    browser, backend = module.pinned_inputs()
    text = browser.decode()
    prefix = text[:text.index('\npackages:\n')]
    prefix = prefix.replace('\nimporters:\n', "\noverrides:\n  '@grpc/grpc-js': 1.14.5\n\nimporters:\n")
    prefix = prefix.replace('specifier: ^4.0.1', 'specifier: 4.0.1').replace('specifier: ^11.10.0', 'specifier: 11.10.0')
    sections = []
    for section in ('packages', 'snapshots'):
        rows = module.blocks(text, section)
        trusted = module.blocks(backend.decode(), section)
        del rows[module.OLD]
        for name in module.NEW:
            block = trusted[name]
            if section == 'snapshots':
                block = block.replace('    optional: true\n', '')
                if len(block.splitlines()) == 1:
                    block = block.rstrip() + ' {}\n'
            rows[name] = block
        if section == 'snapshots':
            key = '@firebase/firestore@4.8.0(@firebase/app@0.13.2)'
            rows[key] = rows[key].replace("'@grpc/grpc-js': 1.9.16", "'@grpc/grpc-js': 1.14.5")
        sections.append('\n' + section + ':\n\n' + '\n'.join(rows[k] for k in sorted(rows)))
    return (prefix + ''.join(sections)).encode(), browser, backend


class ProbeInputs(unittest.TestCase):
    def test_installed_verifier_checks_receipt_containment_versions_and_lock_without_sdk_execution(self):
        candidate, browser, backend = modeled_lock()
        receipt = module.validate_lock(candidate, browser, backend)

        class MemoryPath:
            def __init__(self, key='', changes=None):
                self.key, self.changes = key, changes or {}

            def __truediv__(self, name):
                return MemoryPath('/'.join(filter(None, [self.key, name])), self.changes)

            def resolve(self, strict=False):
                return self

            def is_relative_to(self, base):
                return self.key != self.changes.get('escape')

            def read_bytes(self):
                if self.key in self.changes:
                    return self.changes[self.key]
                if self.key == 'package.json':
                    return module.PACKAGE
                if self.key == 'pnpm-workspace.yaml':
                    return module.WORKSPACE_YAML
                if self.key.endswith('lock.yaml'):
                    return candidate
                if self.key == 'resolved-lock-receipt.json':
                    return json.dumps(receipt).encode()
                for name, version in [('@firebase/rules-unit-testing', '4.0.1'),
                                      ('firebase', '11.10.0'), ('@grpc/grpc-js', '1.14.5')]:
                    if self.key.endswith('/' + name + '/package.json'):
                        return json.dumps({'name': name, 'version': version}).encode()
                raise AssertionError('Unexpected model read: ' + self.key)

        grpc = 'node_modules/.pnpm/@grpc+grpc-js@1.14.5/node_modules/@grpc/grpc-js/package.json'
        installed_lock = 'node_modules/.pnpm/lock.yaml'
        changes = [None,
                   {'resolved-lock-receipt.json': json.dumps({**receipt, 'candidateLockSha256': '0' * 64}).encode()},
                   {'escape': grpc}, {'escape': installed_lock},
                   {grpc: b'{"name":"@grpc/grpc-js","version":"1.9.16"}'},
                   {'node_modules/firebase/package.json': b'{"name":"wrong","version":"11.10.0"}'},
                   {installed_lock: candidate + b'\n'}, {'package.json': b'{}'},
                   {'pnpm-workspace.yaml': b'{}'}]
        for change in changes:
            with self.subTest(change=list(change or {})), \
                 patch.object(module, 'project', return_value=MemoryPath(changes=change)), \
                 patch.object(module, 'WORKSPACE', MemoryPath(changes=change)), \
                 patch.object(module, 'regular'), \
                 patch.object(module, 'pinned_inputs', return_value=(browser, backend)):
                if change is None:
                    module.verify(installed=True)
                else:
                    with self.assertRaises(ValueError):
                        module.verify(installed=True)

    def test_metadata_file_model_rejects_links_wrong_type_and_oversize_without_any_sdk_read(self):
        def item(link=False, directory=False, size=100):
            return SimpleNamespace(is_symlink=lambda: link, is_junction=lambda: False,
                                   is_file=lambda: not directory, stat=lambda: SimpleNamespace(st_size=size))
        module.regular(item())
        for bad in (item(link=True), item(directory=True), item(size=262145)):
            with self.assertRaises(ValueError):
                module.regular(bad)
        source = (ROOT / 'tools/package8-browser-sdk-probe-inputs.py').read_text()
        self.assertIn('installed_lock.resolve(strict=True).is_relative_to(base)', source)
        self.assertIn('json.loads(recorded_file.read_bytes()) != receipt', source)

    def test_exact_expected_closure_preserves_85_existing_packages_and_adds_only_reviewed_three(self):
        candidate, browser, backend = modeled_lock()
        receipt = module.validate_lock(candidate, browser, backend)
        self.assertEqual(receipt['packageVersions'], 88)
        self.assertEqual(receipt['candidateLockSha256'], module.sha(candidate))
        self.assertNotIn(module.OLD.encode(), candidate)
        for name in module.NEW:
            self.assertIn(name.encode(), candidate)
        self.assertEqual(module.PACKAGE.count(b'4.0.1'), 1)
        self.assertNotIn(b'scripts', module.PACKAGE)

    def test_graph_integrity_importer_peer_optional_or_unrelated_drift_denies(self):
        candidate, browser, backend = modeled_lock()
        mutations = [candidate.replace(b'1.14.5', b'1.14.6'),
                     candidate.replace(b'\nimporters:\n', b'\npatchedDependencies:\n  evil: ../foreign.patch\n\nimporters:\n'),
                     candidate.replace(b'specifier: 4.0.1', b'specifier: ^4.0.1'),
                     candidate.replace(b'    optional: true', b'    optional: false'),
                     candidate.replace(b'tslib: 2.8.1', b'tslib: 2.8.2'),
                     candidate.replace(b'sha512-', b'sha256-', 1),
                     candidate.replace(b'resolution: {integrity:', b'resolution: {tarball: https://foreign/, integrity:', 1),
                     candidate.replace(b"'@js-sdsl/ordered-map': 4.4.2", b"'@js-sdsl/ordered-map': 4.4.3")]
        # All snapshots in this specific source may lack optional flags; do not
        # count an unchanged mutation as a fault test.
        for changed in mutations:
            if changed != candidate:
                with self.subTest(digest=module.sha(changed)):
                    with self.assertRaises((ValueError, KeyError)):
                        module.validate_lock(changed, browser, backend)
        with self.assertRaises(ValueError):
            module.validate_lock(candidate, browser + b'\n', backend)

    def test_source_is_isolated_no_manager_network_sdk_or_cleanup_invocation(self):
        source = (ROOT / 'tools/package8-browser-sdk-probe-inputs.py').read_text()
        for token in ['subprocess', 'requests.', 'urllib', 'shutil.rmtree', 'unlink(', 'os.system']:
            self.assertNotIn(token, source)
        self.assertIn("open('xb')", source)
        self.assertIn("strictDepBuilds: true", source)
        self.assertIn("--prepare-approved-probe-root", source)


if __name__ == '__main__':
    unittest.main()
