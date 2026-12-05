import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('refresh', REPO / 'tools/package8-protected-refresh.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Tests(unittest.TestCase):
    def test_all_frozen_sources_match(self):
        for name, (size, digest) in m.PINS.items():
            data = (REPO / 'tools' / name).read_bytes()
            with self.subTest(name=name):
                self.assertEqual((len(data), hashlib.sha256(data).hexdigest()), (size, digest))

    def test_patch_preserves_queries_and_predicates(self):
        source = (REPO / 'tools/package8-staging-readonly-inventory-v10.sh').read_bytes()
        parser = (REPO / 'tools/package8-inventory-output-parser-v10.sh').read_bytes()
        changed, changed_parser = m.retained_sources(source, parser)
        self.assertEqual(source.split(b'trap cleanup EXIT\n', 1)[1], changed.split(b'trap retain_evidence EXIT\n', 1)[1])
        self.assertNotIn(b'rm -rf', changed)
        self.assertEqual(changed_parser.replace(b'INVENTORY_RETAINED_PASS', b'INVENTORY_CLEANUP_PASS'), parser)
        self.assertIn(m.INVENTORY.as_posix().encode(), changed)

    def test_baseline_drift_and_duplicate_fail(self):
        expected = ('INVENTORY_MANIFEST_SHA=' + m.BASELINE_MANIFEST + '\n').encode()
        m.match_inventory(expected)
        for data in (b'', expected * 2, expected.replace(b'83aa', b'1234')):
            with self.assertRaises(ValueError):
                m.match_inventory(data)

    def test_source_failure_precedes_creation_and_cloud(self):
        with patch.object(m, 'read_pin', side_effect=ValueError('pin')), patch.object(m, 'run') as run, patch.object(m, 'write_new') as write:
            self.assertEqual(m.main(), 1)
            run.assert_not_called()
            write.assert_not_called()

    def test_unexpected_inventory_change_fails_patch(self):
        source = (REPO / 'tools/package8-staging-readonly-inventory-v10.sh').read_bytes()
        parser = (REPO / 'tools/package8-inventory-output-parser-v10.sh').read_bytes()
        for changed in (source.replace(b"readonly INVENTORY_ROOT=", b"readonly OTHER_ROOT="), source + b'\nrm -f example\n'):
            with self.assertRaises(ValueError):
                m.retained_sources(changed, parser)

    def test_environment_excludes_shell_and_cloud_overrides(self):
        env = m.environment()
        for key in ('BASH_ENV', 'ENV', 'GOOGLE_APPLICATION_CREDENTIALS', 'PAL_P8_DIAGNOSTIC_MODE'):
            self.assertNotIn(key, env)
        self.assertEqual(env['CLOUDSDK_CORE_PROJECT'], 'pal-safety-hub-staging')

    def test_exact_hosting_record_and_digest_agree(self):
        m.match_hosting_release(m.HOSTING_RELEASE_OUTPUT)
        record = {'release':'1788135398604000','version':'ce0dcb55fcb37d0d','type':'DEPLOY','time':'2026-08-31T00:16:38.604Z','status':'FINALIZED'}
        digest = hashlib.sha256((json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()).hexdigest()
        self.assertIn(('P8_HOSTING_RELEASE_SHA|' + digest + '\n').encode(), m.HOSTING_RELEASE_OUTPUT)

    def test_changed_hosting_identity_even_with_unchanged_page_bytes_fails(self):
        baseline = m.HOSTING_RELEASE_OUTPUT
        for data in (baseline.replace(b'1788135398604000', b'1788135398604001'),
                     baseline.replace(b'ce0dcb55fcb37d0d', b'ce0dcb55fcb37d0e'),
                     baseline.replace(b'484446', b'000000'), b'', baseline * 2,
                     baseline + b'extra\n', b'P8_HOSTING_RELEASE_PASS\n',
                     baseline.replace(b'\n', b'\r\n')):
            with self.subTest(data=data), self.assertRaises(ValueError):
                m.match_hosting_release(data)

    def test_main_rejects_changed_release_after_all_other_checks_pass(self):
        sources = {(m.UPLOAD / (m.UPLOAD_PREFIX + name)): (REPO / 'tools' / name).read_bytes() for name in m.PINS}
        runs = [(0, ('INVENTORY_MANIFEST_SHA=' + m.BASELINE_MANIFEST + '\n').encode()),
                (0, b'P8_INVENTORY_PARSE_PASS\n'), (0, b'P8_ACTIVE_RULES_BASELINE_PASS\n'),
                (0, b'P8_HOSTING_BYTES_PASS\n'),
                (0, m.HOSTING_RELEASE_OUTPUT.replace(b'1788135398604000', b'1788135398604001'))]
        with patch.object(m, 'read_pin', side_effect=lambda path,*args:sources[path]), patch.object(Path, 'mkdir'), patch.object(m, 'write_new') as write, patch.object(m, 'run', side_effect=runs):
            self.assertEqual(m.main(), 1)
            self.assertEqual(write.call_args.args, ('RESULT', b'P8_PROTECTED_REFRESH_STOP|HOSTING_RELEASE\n'))


if __name__ == '__main__':
    unittest.main()
