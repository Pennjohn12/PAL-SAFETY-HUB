"""Source/packaging checks only. No SDK import, archive write or deployment."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('candidate_source', ROOT / 'tools/package8-linked-field-candidate-source.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class CandidateSource(unittest.TestCase):
    def test_explicit_status_profile_adds_only_two_closed_sources_and_one_bounded_route(self):
        original, baseline = module.build_candidate()
        files, record = module.build_candidate(include_assignment_status=True)
        self.assertEqual(len(files), 47)
        self.assertEqual(record['canonicalFiles'], 29)
        self.assertEqual(len(record['callableNames']), 11)
        self.assertEqual(len(record['requireRewrites']), 11)
        extra = [row for row in record['requireRewrites'] if row not in baseline['requireRewrites']]
        self.assertEqual(extra, [
            {'source': 'functions/incident-reviewer-status-session.js', 'from': '../functions-employee-link/activation-mode', 'to': '../activation-mode'},
            {'source': 'functions/incident-reviewer-status-session.js', 'from': '../functions-employee-link/callable-error', 'to': '../callable-error'}])
        self.assertEqual(set(files)-set(original), {'linked-field/incident-reviewer-status-callable-candidate.js', 'linked-field/incident-reviewer-status-session.js'})
        self.assertEqual(record, json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_10_REVIEWER_STATUS_SOURCE_MANIFEST.json').read_bytes()))
        for name in original:
            if name != 'linked-field-candidate.js':
                self.assertEqual(files[name], original[name])
        for invalid in [None, 1, 'enabled', {}]:
            with self.assertRaises(ValueError):
                module.build_candidate(include_assignment_status=invalid)

    def test_closed_45_file_package_preserves_frozen_disk_source_and_exact_disabled_derivative(self):
        files, record = module.build_candidate()
        self.assertEqual(len(files), 45)
        self.assertEqual(record['canonicalFiles'], 27)
        self.assertEqual(len(record['callableNames']), 10)
        self.assertEqual(len(record['requireRewrites']), 9)
        self.assertEqual(record, json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_10_HISTORY_CATALOG_SOURCE_MANIFEST.json').read_bytes()))
        frozen = (ROOT / 'functions-employee-link/index.js').read_bytes()
        old = b"exports.submitLinkedEmployeeFieldFormV2 = callable('submitLinkedEmployeeFieldFormV2');"
        replacement = b'// Submission registration is supplied by the candidate entry.'
        self.assertEqual(frozen.count(old), 1)
        self.assertEqual(files['index.js'], frozen.replace(old, replacement))
        self.assertEqual(record['requireRewrites'][0], {'source': 'functions-employee-link/index.js', 'from': old.decode(), 'to': replacement.decode()})
        before = json.loads((ROOT / 'functions-employee-link/package.json').read_bytes())
        after = json.loads(files['package.json'])
        self.assertEqual(after.pop('main'), 'linked-field-candidate.js')
        before.pop('main')
        self.assertEqual(after, before)
        for name in ['pnpm-lock.yaml', 'pnpm-workspace.yaml', '.env.pal-safety-hub-staging']:
            self.assertEqual(files[name], (ROOT / 'functions-employee-link' / name).read_bytes())
        self.assertFalse(any('node_modules' in name or name.startswith('../') for name in files))

    def test_every_canonical_body_is_unchanged_except_explicit_directory_only_require_rewrites(self):
        files, record = module.build_candidate()
        for row in record['files']:
            if row['source'].startswith('functions/'):
                expected = (ROOT / row['source']).read_bytes().replace(b"'../functions-employee-link/", b"'../").replace(b'"../functions-employee-link/', b'"../')
                self.assertEqual(files[row['path']], expected)
        for name, body in files.items():
            if name.endswith('.js'):
                for requirement in module.dependencies(body):
                    if requirement.startswith('.'):
                        self.assertIn(module.resolve(name, requirement), files)
                    else:
                        self.assertIn(requirement, module.EXTERNAL)

    def test_drift_missing_computed_external_and_escaping_require_inputs_fail_closed(self):
        def patched(name, change):
            def read(key):
                original = module.read_source(key)
                return change(original) if key == name else original
            return read
        cases = [('functions-employee-link/index.js', lambda b: b + b'\n'),
                 ('functions-employee-link/pnpm-lock.yaml', lambda b: b + b'\n'),
                 ('functions/employee-link-policy.js', lambda b: b + b'\n'),
                 ('functions/linked-field-callable-candidate.js', lambda b: b + b"\nrequire('https');"),
                 ('functions/linked-field-callable-candidate.js', lambda b: b + b'\nrequire(dynamic);'),
                 ('functions/linked-field-callable-candidate.js', lambda b: b + b"\nrequire('../../outside');")]
        for name, change in cases:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    module.build_candidate(patched(name, change))
        def missing(key):
            if key == 'functions/linked-field-session-service.js':
                raise FileNotFoundError('fixed synthetic missing source')
            return module.read_source(key)
        with self.assertRaises(FileNotFoundError):
            module.build_candidate(missing)


if __name__ == '__main__':
    unittest.main()
