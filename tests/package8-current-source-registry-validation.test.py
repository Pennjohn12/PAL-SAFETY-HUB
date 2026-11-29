import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / 'tools' / 'package8-current-source-registry-validation.ps1'
EXTRACTOR = ROOT / 'tools' / 'package8-current-source-extract.py'
RUNTIME = ROOT / 'tools' / 'package8-current-source-runtime-check.js'
LOCK = ROOT / 'functions-employee-link' / 'pnpm-lock.yaml'
NODE = Path(r'C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe')

spec = importlib.util.spec_from_file_location('extractor', EXTRACTOR)
extractor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(extractor)


class RegistryValidationPreparationTests(unittest.TestCase):
    def test_exact_registry_integrity_and_no_fallback_urls(self):
        lock = LOCK.read_text(encoding='utf-8')
        self.assertNotIn('http://', lock)
        self.assertNotIn('https://', lock)
        self.assertNotIn('tarball:', lock)
        self.assertEqual(lock.count('resolution: {integrity: sha512-'), 301)
        runner = RUNNER.read_text(encoding='utf-8')
        self.assertGreaterEqual(runner.count('https://registry.npmjs.org/'), 3)
        without_registry = runner.replace('https://registry.npmjs.org/', '')
        self.assertNotIn('https://', without_registry)
        self.assertNotIn('http://', without_registry)
        for flag in ("'--frozen-lockfile'", "'--ignore-scripts'", "'--prod'",
                     "'--store-dir'", "'--cache-dir'", "'npm_config_cache'", "'npm_config_userconfig'",
                     "'npm_config_globalconfig'", "'XDG_CONFIG_HOME'", "'APPDATA'"):
            self.assertIn(flag, runner)
        self.assertNotIn("'--config-dir'", runner)
        pnpm = extractor.load_reader().pnpm_values()
        bundle = pnpm['dist/pnpm.mjs'].decode('utf-8')
        for option in ('cache-dir', 'store-dir', 'frozen-lockfile', 'ignore-scripts'):
            self.assertRegex(bundle, rf"""["']{re.escape(option)}["']""")

    def test_runner_uses_reviewed_acl_process_tree_stream_and_caps(self):
        runner = RUNNER.read_text(encoding='utf-8')
        for token in ('Initialize-SecureWorkspace', 'Require-ExactWorkspaceAcl', 'Stop-ExactTree',
                      'Wait-CopyTasks', 'PalBoundedWriteStream', 'PROCESS_OUTPUT_CAP',
                      'PROCESS_TIMEOUT', 'PROCESS_TREE_TERMINATION_FAILED',
                      'P8_CURRENT_SOURCE_WORKSPACE_PRESERVED'):
            self.assertIn(token, runner)
        for token in ("$Executor -ne 'CONTROL_ROOM'", "$executionLockHandle=[System.IO.File]::Open",
                      "'CreateNew','ReadWrite','None'", 'pal-p8-current-source-registry-c93cb27-r2.lock'):
            self.assertIn(token, runner)
        self.assertNotIn('Remove-Item -LiteralPath $executionLock', runner)
        for forbidden in ('firebase deploy', 'gcloud ', 'Invoke-WebRequest', 'Start-BitsTransfer',
                          'npm install', '--global'):
            self.assertNotIn(forbidden, runner)
        self.assertEqual(runner.count("'--no-frozen-lockfile'"), 1)
        resolution = runner[runner.index("$stage='SDK14_LOCK_RESOLUTION'"):runner.index("$stage='REGISTRY_INSTALL'")]
        self.assertIn("'--lockfile-only'", resolution)
        self.assertIn("'--strict-peer-dependencies'", resolution)
        self.assertEqual(runner.count('Remove-Item'), 2)
        self.assertIn('Remove-ValidatedSelfTestRoot', runner)
        self.assertIn('node-version.stdout', runner)
        self.assertIn('pnpm-version.stdout', runner)
        self.assertIn('syntax-{0:D2}.stdout', runner)
        self.assertIn('PROCESS_DESCENDANT_REMAINS', runner)
        self.assertIn('sinkProbe', runner)
        self.assertIn("payload\\source\\functions-employee-link", runner)

    @unittest.skipUnless(os.environ.get('PAL_CONTROL_ROOM_PROCESS_SELFTEST') == '1',
                         'Control Room must separately authorize executable process self-tests')
    def test_real_timeout_grandchild_and_output_cap_selftest(self):
        environment = dict(os.environ)
        environment['PSModulePath'] = ';'.join((
            str(Path.home() / 'Documents' / 'WindowsPowerShell' / 'Modules'),
            r'C:\Program Files\WindowsPowerShell\Modules',
            r'C:\Windows\system32\WindowsPowerShell\v1.0\Modules',
        ))
        result = subprocess.run([
            'powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', str(RUNNER),
            '-ProcessBoundarySelfTest', '-Executor', 'CONTROL_ROOM'], cwd=ROOT, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=60, check=False, env=environment)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), 'P8_CURRENT_SOURCE_PROCESS_BOUNDARY_SELFTEST_PASS')
        self.assertEqual(result.stderr, '')
        self.assertFalse(Path(r'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-bounded-process-selftest-5f171da').exists())
        self.assertFalse(Path(r'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-source-registry-c93cb27-r2').exists())

    def test_extractor_create_new_and_rejects_occupied_destination(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'tree'
            extractor.create_tree(root, {'a/b.txt': b'fixed'})
            self.assertEqual((root / 'a' / 'b.txt').read_bytes(), b'fixed')
            with self.assertRaises(ValueError):
                extractor.create_tree(root, {'a/b.txt': b'fixed'})

    def test_runtime_check_has_exact_guards_and_network_denials(self):
        source = RUNTIME.read_text(encoding='utf-8')
        for name in ('node:net', 'node:http', 'node:https', 'node:http2', 'node:dns',
                     'node:tls', 'node:dgram'):
            self.assertIn(name, source)
        for entrypoint in ('globalThis.fetch', 'Socket.prototype.connect', 'dns\').promises',
                           "http2').connect"):
            self.assertIn(entrypoint, source)
        self.assertEqual(source.count('assert.throws(probe'), 1)
        self.assertEqual(source.count("functions[name].run"), 2)
        self.assertIn("error.code === 'unauthenticated'", source)
        self.assertIn("error.code === 'failed-precondition'", source)
        self.assertIn('P8_CURRENT_SOURCE_RUNTIME_CHECK_PASS', source)
        result = subprocess.run([str(NODE), str(RUNTIME), '--network-selftest'], cwd=ROOT,
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=10, check=False)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, 'P8_CURRENT_SOURCE_NETWORK_GUARD_SELFTEST_PASS\n')
        self.assertEqual(result.stderr, '')


if __name__ == '__main__':
    unittest.main()
