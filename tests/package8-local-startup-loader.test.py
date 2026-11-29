"""Focused static boundary tests; does not load vendor/app code or make network calls."""
import hashlib
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / 'tools/package8-local-startup-loader.cjs').read_text()
PS = (ROOT / 'tools/package8-local-startup-loader-run.ps1').read_text()


class Boundary(unittest.TestCase):
    def test_one_real_loader_no_handler_or_listener(self):
        self.assertEqual(len(re.findall(r'await getUserFunction\(', JS)), 1)
        self.assertNotRegex(JS, r'loaded\.userFunction\(')
        self.assertIn("Server.prototype.listen = deny", JS)
        self.assertIn("stage = 'GUARDS'", JS)
        self.assertLess(JS.index('guardFileReads(guard);'), JS.index('require(LOADER);'))

    def test_fixed_output_capture_and_guards(self):
        self.assertIn('process.stdout.write = capture; process.stderr.write = capture;', JS)
        for marker in ['child_process', 'worker_threads', 'dns', 'http2', 'fs.promises.readFile', 'guard.count(), 0']:
            self.assertIn(marker, JS)
        self.assertIn("assert.equal(process.version, 'v22.23.2')", JS)
        self.assertIn('GOOGLE_APPLICATION_CREDENTIALS', JS)

    def test_source_binding_and_no_install_or_cleanup(self):
        self.assertIn('$zip.Entries.Count -ne 17', PS)
        self.assertIn('Require-OwnedFile (Join-Path $base $entry.FullName) $entry.Length $digest', PS)
        self.assertIn('f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6', PS)
        self.assertNotRegex(PS, r'(?i)Remove-Item|Invoke-WebRequest|npm install|pnpm install|\bgcloud\s|firebase deploy')

    def test_claim_process_and_pins(self):
        self.assertIn("'attempt.claim'),'CreateNew'", PS)
        self.assertIn('20000 2048 $fixed', PS)
        self.assertIn("'LOADER_ONCE'", PS)
        digest = hashlib.sha256((ROOT / 'tools/package8-local-startup-loader.cjs').read_bytes()).hexdigest()
        self.assertIn(digest, PS)
        self.assertIn(".Split([string[]]@('$minimalEnvironment=@')", PS)
        self.assertIn("'result.json'),'CreateNew'", PS)


if __name__ == '__main__':
    unittest.main()
