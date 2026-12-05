"""Offline receipt/provenance checks. No cloud call, checker main or writes."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / 'PAL_CONTROL/PACKAGE_8_SDK14_BUILD_CONTEXT_PASS_2026_10_16.json'


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class ReceiptTests(unittest.TestCase):
    def test_preserved_execution_scope_and_source(self):
        value = json.loads(RECEIPT.read_text())
        raw = (ROOT / 'tools/package8-sdk14-build-context.py').read_bytes()
        self.assertEqual(len(raw), value['checker']['bytes'])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), value['checker']['sha256'])
        self.assertEqual((value['invocations'], value['exitCode'], value['commandCount']), (1, 0, 18))
        records = value['records']
        labels = [r['label'] for r in records]
        expected = ['BUILD_DEFAULT', 'PROJECT_IAM', 'RUNTIME', 'USER_KEYS', 'RUNTIME_IAM', 'FUNCTIONS_INVENTORY']
        expected += ['P8_FUNCTION_' + str(i) for i in range(1, 8)] + ['RUN_CENTRAL', 'RUN_EAST']
        self.assertEqual(labels, expected)
        self.assertEqual(value['metadataRecords'], len(records))
        for record in records:
            self.assertRegex(record['sha256'], r'^[0-9a-f]{64}$')
        previous = json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_SDK14_REFRESH_PASS_2026_10_15.json').read_text())
        self.assertEqual([{'name': r['name'], 'updateTime': r['updateTime']} for r in records[6:13]], previous['functions'])
        self.assertEqual(value['commonP8Flags']['state'], 'FAILED')
        self.assertIn('TOOLS_ACTAS_COST_PROTECTED_COMPARISON_RELEASE', value['incompleteMarker'])

    def test_unique_digest_reconciliation_without_changing_original_flag(self):
        value = json.loads(RECEIPT.read_text())
        observed = value['records'][0]
        project, number = 'pal-safety-hub-staging', '353920863212'
        worker = number + '-compute@developer.gserviceaccount.com'
        matches = []
        for p in (project, number):
            for account in (worker, f'projects/{project}/serviceAccounts/{worker}', f'projects/{number}/serviceAccounts/{worker}'):
                candidate = {'name': f'projects/{p}/locations/us-central1/defaultServiceAccount', 'serviceAccountEmail': account}
                if digest(candidate) == observed['sha256']:
                    matches.append(candidate)
        self.assertEqual(matches, [value['localDefaultIdentityReconciliation']['matchingValue']])
        self.assertEqual(digest(matches[0]), value['localDefaultIdentityReconciliation']['matchingSha256'])
        self.assertIs(observed['flags']['historicalWorker'], False)
        wrong = dict(matches[0], serviceAccountEmail=worker)
        self.assertNotEqual(digest(wrong), observed['sha256'])


if __name__ == '__main__':
    unittest.main()
