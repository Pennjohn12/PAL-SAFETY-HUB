"""Reuse actual approved transport regression cases with new ZIP, no network."""
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


policy = load('policy_upload', 'tools/package8-script-policy-upload.py')
baseline = load('original_upload_tests', 'tests/package8-sdk14-source-upload.test.py')
baseline.m = policy.configure((ROOT / 'tools/package8-sdk14-source-upload.py').read_bytes())
baseline.ZIP = (ROOT / 'output/package8-script-policy-3139c79/source.zip').read_bytes()
baseline.HEADERS = {'x-goog-generation': ['123'], 'etag': ['"' + hashlib.md5(baseline.ZIP).hexdigest() + '"']}


class PolicyUploadTests(baseline.UploadTests):
    def test_frozen_payload_determinism_and_existing_checker(self):
        package = load('policy_package', 'tools/package8-script-policy-package.py')
        payload, manifest = package.prepare()
        self.assertEqual(payload, baseline.ZIP)
        self.assertEqual(hashlib.sha256(payload).hexdigest(), policy.ZIP_SHA)
        self.assertEqual(manifest['changedMembers'], ['pnpm-workspace.yaml'])
        self.assertEqual(baseline.m.ROOT.as_posix(), '/home/jvpanettiere/.pal-p8-script-policy-upload-3139c79')
        with self.assertRaises(ValueError):
            policy.configure((ROOT / 'tools/package8-sdk14-source-upload.py').read_bytes() + b'x')

    def test_new_receipt_does_not_claim_old_archive_or_build_authorization(self):
        code, _, _, _, saved = self.execute()
        self.assertEqual(code, 0)
        receipt = saved['upload-receipt.json']
        self.assertNotIn('reviewedSourceArchiveSha256', receipt)
        self.assertEqual(receipt['reviewedSourceZipSha256'], policy.ZIP_SHA)
        self.assertEqual(receipt['reviewedWorkspaceSha256'], policy.WORKSPACE_SHA)
        self.assertFalse(receipt['sourceAccessGranted'])
        self.assertFalse(receipt['buildReady'])
        with self.assertRaises(ValueError):
            baseline.m.upload_receipt(baseline.HEADERS, b'', baseline.TARGET['storageSource'], b'wrong')

    def test_transfer_deterministic_and_rejects_drift(self):
        transfer = load('policy_transfer', 'tools/package8-script-policy-upload-transfer.py')
        runner = (ROOT / 'tools/package8-script-policy-upload.py').read_bytes()
        command = transfer.prepare(runner, baseline.ZIP)
        self.assertEqual(command, transfer.prepare(runner, baseline.ZIP))
        self.assertIn("root=parent/'.pal-p8-script-policy-upload-3139c79'", command)
        self.assertIn("verified(parent/'.pal-p8-sdk14-source-upload-a42fda1'", command)
        self.assertNotIn('--upload-reviewed-source-once', command)
        for raw, payload in ((runner + b'x', baseline.ZIP), (runner, b'wrong')):
            with self.assertRaises(ValueError):
                transfer.prepare(raw, payload)


if __name__ == '__main__':
    unittest.main()
