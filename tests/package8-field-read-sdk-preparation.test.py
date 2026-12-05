import importlib.util
import inspect
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('sdk_prepare', ROOT / 'tools/package8-field-read-sdk-prepare.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class PreparationTests(unittest.TestCase):
    def test_historically_pinned_policy_cache_without_copy_or_manager(self):
        body = module.reviewed_policy_cache()
        self.assertEqual((len(body), module.digest(body)), module.POLICY_PIN)
        source = inspect.getsource(module.prepare)
        self.assertIn("write_new(ROOT / 'cache/lockfile-verified.jsonl', policy)", source)
        self.assertIn('if reviewed_policy_cache() != policy:', source)
        self.assertNotIn('json.loads(policy)', source)

    def test_policy_cache_bad_history_and_bad_original_deny(self):
        with patch.object(Path, 'read_bytes', return_value=b'corrupt'):
            with self.assertRaisesRegex(ValueError, 'policy history pin'):
                module.reviewed_policy_cache()
        with patch.object(module, 'pinned', side_effect=ValueError('pin')):
            with self.assertRaisesRegex(ValueError, 'pin'):
                module.reviewed_policy_cache()
        with patch.object(Path, 'is_junction', return_value=True):
            with self.assertRaises(ValueError):
                module.reviewed_policy_cache()

    def test_strict_version_option_registered_in_pinned_pnpm_source(self):
        code = module.load_reader().pnpm_values()['dist/pnpm.mjs'].decode()
        table = code.split('pnpmTypes = {', 1)[1].split('\n    };', 1)[0]
        self.assertIn('"pm-on-fail": ["download", "error", "warn", "ignore"]', table)
        self.assertNotIn('manage-package-manager-versions', table)
        self.assertIn('pm2.onFail === "download" && !isExecutedByCorepack()', code)
        self.assertIn('const shouldError = pm2.onFail === "error" || pm2.onFail === "download";', code)
        runner = (ROOT / 'tools/package8-field-read-sdk-restore.ps1').read_text()
        self.assertIn("'--pm-on-fail=error'", runner)
        self.assertNotIn('--manage-package-manager-versions', runner)

    def test_cache_link_entry_and_depth_bounds_without_copying(self):
        root = MagicMock()
        root.is_symlink.return_value = False
        root.is_junction.return_value = True
        root.is_dir.return_value = True
        with self.assertRaises(ValueError):
            module.cache_inventory(root)
        root.is_junction.return_value = False
        with patch.object(module.os, 'walk', return_value=[('/cache', ['x'] * 20001, [])]):
            with self.assertRaises(ValueError):
                module.cache_inventory(root)
        parent = MagicMock()
        parent.relative_to.return_value.parts = ('x',) * 33
        with patch.object(module.os, 'walk', return_value=[('/cache', [], [])]), patch.object(module, 'Path', return_value=parent):
            with self.assertRaises(ValueError):
                module.cache_inventory(root)
        parent.relative_to.return_value.parts = ()
        child = parent.__truediv__.return_value
        child.is_symlink.return_value = True
        with patch.object(module.os, 'walk', return_value=[('/cache', ['child'], [])]), patch.object(module, 'Path', return_value=parent):
            with self.assertRaises(ValueError):
                module.cache_inventory(root)

    def test_relative_paths(self):
        self.assertTrue(module.valid_relative('v11/files/ab/hash-exec'))
        for value in ('', '/absolute', '../escape', 'a/../b', 'a//b', 'a\\b', 'C:/x', './x'):
            self.assertFalse(module.valid_relative(value))

    def test_exact_source_inputs_without_install(self):
        for name, pin in module.INPUTS.items():
            self.assertEqual(len(module.pinned(ROOT / 'functions-employee-link' / name, pin)), pin[0])
        source = inspect.getsource(module)
        self.assertNotIn('subprocess', source)
        self.assertNotIn('shutil', source)
        self.assertNotIn('rmtree', source)
        self.assertIn("path.open('xb')", source)
        self.assertIn('len(result) > 20000', source)
        self.assertIn('size > 268435456', source)
        self.assertIn('followlinks=False', source)
        self.assertIn('path.is_junction()', source)
        self.assertIn('sdk.resolve(strict=True).is_relative_to', source)

    def test_complete_portable_pnpm_archive_validation_only(self):
        # In-memory archive/hash verification only: no extraction or manager run.
        values = module.load_reader().pnpm_values()
        self.assertEqual(len(values), 891)
        self.assertIn('bin/pnpm.mjs', values)
        self.assertEqual(module.digest(values['bin/pnpm.mjs']),
                         'ff3224d46b47fbb24a7e9fe15fededef7e00892d07d4e376b6762d4899906bfd')


if __name__ == '__main__':
    unittest.main()
