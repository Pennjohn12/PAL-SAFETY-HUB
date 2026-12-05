import contextlib
import importlib.util
import io
from pathlib import Path
import stat
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('provider_runner', ROOT/'tools/package8-provider-readback-run.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


class RunnerTests(unittest.TestCase):
    def test_import_and_invalid_arguments_do_not_bootstrap_or_execute(self):
        with patch.object(m, 'verified_modules') as bootstrap, contextlib.redirect_stdout(io.StringIO()) as output:
            for argv in ([], ['--verify-once','--retry'], ['--deploy']):
                self.assertEqual(m.main(argv), 1)
            bootstrap.assert_not_called()
        self.assertEqual(output.getvalue(), 'P8_PROVIDER_METADATA_STOP|LOCAL\n'*3)

    def test_exact_file_shape_rejects_owner_mode_link_directory_and_size(self):
        good = dict(st_mode=stat.S_IFREG|0o600, st_uid=7, st_size=100)
        self.assertTrue(m.valid_file(types.SimpleNamespace(**good), 7))
        for change in ({'st_uid':8}, {'st_mode':stat.S_IFLNK|0o600},
                       {'st_mode':stat.S_IFDIR|0o700}, {'st_mode':stat.S_IFREG|0o644},
                       {'st_size':0}, {'st_size':65537}):
            self.assertFalse(m.valid_file(types.SimpleNamespace(**(good|change)), 7))

    def test_all_bootstrap_errors_are_fixed_and_never_execute(self):
        with patch.object(m, 'verified_modules', side_effect=RuntimeError('SENSITIVE_TOKEN_PATH')), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(m.main(['--verify-once']), 1)
        self.assertEqual(output.getvalue(), 'P8_PROVIDER_METADATA_STOP|LOCAL\n')

    def test_only_explicit_main_calls_prepared_executor_once_and_keeps_its_exit(self):
        execute = Mock(return_value=1); reader = object(); args = ('fixed',)
        preparation = types.SimpleNamespace(prepare=Mock(return_value=(execute,args)))
        with patch.object(m, 'verified_modules', return_value=(reader,preparation)):
            self.assertEqual(m.main(['--verify-once']), 1)
        preparation.prepare.assert_called_once_with(reader); execute.assert_called_once_with(*args)

    def test_driver_pins_match_exact_local_sources(self):
        import hashlib
        for name, pin in m.PINS.items():
            raw = (ROOT/'tools'/name).read_bytes()
            self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), pin, name)

    def test_bootstrap_validates_every_pin_before_any_definition_executes(self):
        names = [m.HERE/name for name in (*m.PINS, 'package8-provider-readback-run.py')]
        def read(path):
            raw = (ROOT/'tools'/path.name).read_bytes()
            return raw+b'changed' if path.name == 'package8-provider-readback-preparation.py' else raw
        with patch.object(m, '__file__', str(m.HERE/'package8-provider-readback-run.py')), \
             patch.object(m, 'directory'), patch.object(m.Path, 'iterdir', return_value=iter(names)), \
             patch.object(m, 'read_private', side_effect=read), patch.object(m, 'exec', create=True) as evaluate:
            with self.assertRaisesRegex(ValueError, 'PROVIDER_BOOTSTRAP_PIN'): m.verified_modules()
            evaluate.assert_not_called()

    def test_unexpected_executor_exception_never_discloses_raw_text_or_retries(self):
        execute = Mock(side_effect=RuntimeError('SENSITIVE_TOKEN_PATH'))
        preparation = types.SimpleNamespace(prepare=lambda reader: (execute, ()))
        with patch.object(m, 'verified_modules', return_value=(object(), preparation)), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(m.main(['--verify-once']), 1)
        execute.assert_called_once_with()
        self.assertEqual(output.getvalue(), 'P8_PROVIDER_METADATA_STOP|EXECUTION\n')


if __name__ == '__main__': unittest.main()
