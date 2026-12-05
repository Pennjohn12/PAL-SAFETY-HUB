"""Offline synthetic transport; no CLI, network or credentials."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


m = load('bucket_reader', 'tools/package8-sdk14-source-bucket-review.py')
helper = load('gap', 'tools/package8-sdk14-access-gap.py')
context = load('context', 'tools/package8-sdk14-build-context.py')
GOOD = {'name': m.BUCKET, 'projectNumber': m.NUMBER, 'location': 'US-CENTRAL1',
        'metageneration': '3', 'iamConfiguration': {'uniformBucketLevelAccess': {'enabled': True}}}


class BucketTests(unittest.TestCase):
    def execute(self, fault=0, malformed=False, config=None, bucket=None):
        calls = []
        def command(args, cap):
            calls.append(args)
            self.assertIn('--project=' + m.PROJECT, args)
            if len(calls) == fault:
                if malformed: return b'{"private":"SENSITIVE"'
                raise ValueError('SENSITIVE')
            if len(calls) == 1: return (m.ACCOUNT + '\n').encode()
            self.assertIn('--account=' + m.ACCOUNT, args)
            if len(calls) == 2: return json.dumps(config or {}).encode()
            if len(calls) == 3: return json.dumps({'projectId': m.PROJECT, 'projectNumber': m.NUMBER, 'lifecycleState': 'ACTIVE'}).encode()
            return json.dumps(GOOD if bucket is None else bucket).encode()
        out = io.StringIO()
        with patch.object(m, 'load_dependencies', return_value=(helper, context, SimpleNamespace(command=command))), \
             patch.object(m.sys, 'argv', ['reader', '--read-only-source-bucket']), contextlib.redirect_stdout(out):
            code = m.main()
        self.assertNotIn('SENSITIVE', out.getvalue())
        return code, out.getvalue(), calls

    def test_exact_four_calls_and_no_object_access(self):
        code, output, calls = self.execute()
        self.assertEqual(code, 0); self.assertEqual(len(calls), 4)
        self.assertEqual(calls[-1], [m.GCLOUD, 'storage', 'buckets', 'describe',
            'gs://gcf-v2-sources-353920863212-us-central1', '--raw',
            '--project=pal-safety-hub-staging', '--account=jvpanettiere@gmail.com',
            '--format=json(name,projectNumber,location,metageneration,iamConfiguration.uniformBucketLevelAccess.enabled)'])
        self.assertEqual(output.count('P8_SOURCE_BUCKET_RECORD|'), 1)
        self.assertIn('OBSERVATIONS_COMPLETE', output)
        for args in calls:
            self.assertFalse(set(args) & {'objects', 'cp', 'cat', 'ls', 'iam', 'deploy', 'update', 'print-access-token'})

    def test_each_command_and_schema_failure_has_fixed_stop(self):
        for position, label in enumerate(('ACCOUNT', 'CONTEXT', 'PROJECT', 'BUCKET_COMMAND'), 1):
            for malformed in (False, True):
                code, output, calls = self.execute(position, malformed)
                self.assertEqual(code, 1); self.assertEqual(len(calls), position)
                self.assertIn('STOP|' + (label.replace('COMMAND', 'SCHEMA') if malformed else label), output)
                self.assertNotIn('OBSERVATIONS_COMPLETE', output)

    def test_schema_identity_and_strict_booleans(self):
        for key, bad in [('name', 'foreign-bucket'), ('projectNumber', '123'), ('projectNumber', 353920863212),
                         ('location', 'US'), ('metageneration', '0'), ('metageneration', 1),
                         ('metageneration', '01'), ('iamConfiguration', None)]:
            with self.assertRaises(ValueError): m.bucket_record({**GOOD, key: bad})
        for bad in (None, {}, {'uniformBucketLevelAccess': {}}, {'uniformBucketLevelAccess': None},
                    {'uniformBucketLevelAccess': {'enabled': 'true'}}, {'uniformBucketLevelAccess': {'enabled': 1}}):
            with self.assertRaises(ValueError): m.bucket_record({**GOOD, 'iamConfiguration': bad})
        for key in GOOD:
            missing = copy.deepcopy(GOOD); del missing[key]
            with self.assertRaises(ValueError): m.bucket_record(missing)

    def test_false_is_observation_not_authority_and_private_fields_suppressed(self):
        data = copy.deepcopy(GOOD)
        data['iamConfiguration']['uniformBucketLevelAccess']['enabled'] = False
        data['labels'] = {'secret': 'SENSITIVE'}; data['encryption'] = {'defaultKmsKeyName': 'SENSITIVE'}
        before = copy.deepcopy(data)
        record = m.bucket_record(data)
        self.assertFalse(record['conditionalBindingPrerequisiteObserved'])
        for key in ('sourceContentsVerified', 'effectiveAccessVerified', 'futureSourceScopeVerified', 'mutationAuthorized'):
            self.assertFalse(record[key])
        self.assertNotIn('SENSITIVE', json.dumps(record)); self.assertEqual(data, before)

    def test_config_overrides_block_before_bucket_command(self):
        for config in ({'storage': {'additional_headers': 'SENSITIVE'}}, {'storage': None},
                       {'api_endpoint_overrides': {'storage': 'SENSITIVE'}},
                       {'auth': {'impersonate_service_account': 'SENSITIVE'}}, {'proxy': {'address': 'SENSITIVE'}}):
            code, output, calls = self.execute(config=config)
            self.assertEqual(code, 1); self.assertEqual(len(calls), 2); self.assertIn('STOP|CONTEXT', output)

    def test_receipt_identity_pin_and_preserved_helper(self):
        receipt = json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_SOURCE_SCOPE_PASS_2026_10_18.json').read_text())
        self.assertEqual(receipt['observations']['sourceBucket'], m.BUCKET)
        self.assertEqual(receipt['execution']['exitCode'], 0)
        raw = (ROOT / 'tools/package8-sdk14-agent-role-review.py').read_bytes()
        self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (m.HELPER_SIZE, m.HELPER_SHA))
        text = (ROOT / 'tools/package8-sdk14-source-bucket-review.py').read_text()
        for forbidden in ('os.O_CREAT', 'unlink(', 'subprocess', 'urlopen', 'requests.', 'generateUploadUrl'):
            self.assertNotIn(forbidden, text)


if __name__ == '__main__': unittest.main()
