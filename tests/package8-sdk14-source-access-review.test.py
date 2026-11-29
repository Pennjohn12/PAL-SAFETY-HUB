"""Focused offline protocol/schema tests. No CLI/network/credentials or cleanup."""
import base64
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


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec); spec.loader.exec_module(result)
    return result


m = load('review', 'tools/package8-sdk14-source-access-review.py')
upload = load('upload', 'tools/package8-sdk14-source-upload.py')
context = load('context', 'tools/package8-sdk14-build-context.py')
TOKEN = 'SENSITIVE_FAKE_TOKEN_0123456789'
BUCKET = {'name': m.SOURCE['bucket'], 'projectNumber': m.NUMBER, 'location': 'US-CENTRAL1',
          'metageneration': '1', 'iamConfiguration': {'uniformBucketLevelAccess': {'enabled': True}}}
OBJECT = {'bucket': m.SOURCE['bucket'], 'name': m.SOURCE['object'], 'generation': m.SOURCE['generation'],
          'metageneration': '1', 'size': str(m.ZIP_SIZE), 'md5Hash': m.ZIP_MD5, 'contentType': 'application/zip'}
SA = {'name': m.BUILDER_RESOURCE, 'email': m.BUILDER, 'projectId': m.PROJECT,
      'uniqueId': m.BUILDER_UID, 'disabled': False}


class SourceAccessTests(unittest.TestCase):
    def execute(self, fault=0, replacements=None, http_value=None, http_fault=False, save_fault=None):
        values = [(m.ACCOUNT + '\n').encode(), {},
            {'projectId': m.PROJECT, 'projectNumber': m.NUMBER, 'lifecycleState': 'ACTIVE'},
            SA, BUCKET, OBJECT, (TOKEN + '\n').encode()]
        calls = []; requests = []; files = {}
        def command(args, cap):
            calls.append((args, cap)); index = len(calls)
            if index == fault: raise ValueError('SENSITIVE_CLI_ERROR')
            value = (replacements or {}).get(index, values[index - 1])
            return value if type(value) is bytes else json.dumps(value).encode()
        def http(*args):
            requests.append(args)
            if http_fault: raise ValueError('SENSITIVE_HTTP_ERROR')
            value = {'permissions': ['iam.serviceAccounts.actAs']} if http_value is None else http_value
            return {}, value if type(value) is bytes else json.dumps(value).encode()
        def save(name, value):
            if name == save_fault: raise ValueError('SENSITIVE_FILESYSTEM_ERROR')
            self.assertNotIn(name, files); files[name] = copy.deepcopy(value)
        out = io.StringIO(); err = io.StringIO()
        with patch.object(m, 'load', return_value=(upload, context, SimpleNamespace(command=command))), \
             patch.object(upload, 'http_once', side_effect=http), patch.object(m, 'save', side_effect=save), \
             patch.object(m.sys, 'argv', ['runner', '--read-only-source-access-once']), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = m.main()
        self.assertEqual(err.getvalue(), '')
        self.assertNotIn('SENSITIVE', out.getvalue())
        self.assertNotIn('SENSITIVE', json.dumps(files))
        return code, out.getvalue(), calls, requests, files

    def test_exact_seven_cli_one_readonly_post_and_generation_qualified_metadata(self):
        code, out, calls, requests, files = self.execute()
        self.assertEqual(code, 0); self.assertEqual(len(calls), 7); self.assertEqual(len(requests), 1)
        for args, _ in calls:
            self.assertEqual(args[0], m.GCLOUD)
            self.assertIn('--project=' + m.PROJECT, args)
            self.assertFalse(set(args) & {'set-iam-policy', 'add-iam-policy-binding', 'cp', 'cat', 'deploy', 'update', 'create', 'delete'})
        for args, _ in calls[1:]: self.assertIn('--account=' + m.ACCOUNT, args)
        self.assertEqual(calls[4][0][1:6], ['storage', 'buckets', 'describe', 'gs://' + m.SOURCE['bucket'], '--raw'])
        self.assertEqual(calls[5][0][1:6], ['storage', 'objects', 'describe',
            'gs://' + m.SOURCE['bucket'] + '/' + m.SOURCE['object'] + '#' + m.SOURCE['generation'], '--raw'])
        self.assertEqual(calls[5][0][-1], '--format=json(' + m.OBJECT_FIELDS + ')')
        self.assertEqual(calls[6][0][1:3], ['auth', 'print-access-token'])
        self.assertEqual(requests[0], ('iam.googleapis.com', m.ACTAS_PATH, m.ACTAS_BODY,
            {'Authorization': 'Bearer ' + TOKEN, 'Content-Type': 'application/json'}, 'POST'))
        self.assertEqual(set(files), {'attempt.claim', 'observations.json'})
        self.assertIn('OBSERVATIONS_COMPLETE', out)
        record = files['observations.json']
        self.assertTrue(record['callerAuthority']['actAsObserved'])
        self.assertFalse(record['sourceAccessGranted']); self.assertFalse(record['managedCopyVerified'])
        self.assertFalse(record['effectiveBuilderAccessVerified']); self.assertFalse(record['buildReady'])
        self.assertFalse(record['deploymentPerformed']); self.assertFalse(record['object']['sourceContentsDownloaded'])

    def test_every_cli_and_http_failure_stops_without_retry_and_suppresses_raw_errors(self):
        for index, phase in enumerate(('ACCOUNT', 'CONTEXT', 'PROJECT', 'BUILDER', 'BUCKET', 'OBJECT_METADATA', 'TOKEN'), 1):
            for malformed in (False, True):
                options = {'replacements': {index: b'SENSITIVE_NOT_JSON'}} if malformed else {'fault': index}
                code, out, calls, requests, files = self.execute(**options)
                self.assertEqual(code, 1); self.assertEqual(len(calls), index); self.assertEqual(requests, [])
                self.assertIn('STOP|' + phase, out); self.assertNotIn('observations.json', files)
        for options in ({'http_fault': True}, {'http_value': b'SENSITIVE_NOT_JSON'}):
            code, out, calls, requests, files = self.execute(**options)
            self.assertEqual(code, 1); self.assertEqual(len(calls), 7); self.assertEqual(len(requests), 1)
            self.assertIn('STOP|CALLER_ACTAS', out); self.assertNotIn('OBSERVATIONS_COMPLETE', out)

    def test_bucket_identity_unknown_types_and_false_ubla_observation(self):
        for field, value in (('name', 'gcf-v2-uploads-353920863212-us-central1.cloudfunctions.appspot.com'),
                            ('projectNumber', '1'), ('projectNumber', 353920863212), ('location', 'US'),
                            ('metageneration', 1), ('metageneration', '0'), ('metageneration', '01'),
                            ('iamConfiguration', None)):
            with self.assertRaises(ValueError): m.bucket_record({**BUCKET, field: value})
        for value in (None, {}, {'uniformBucketLevelAccess': None},
                      {'uniformBucketLevelAccess': {'enabled': 'true'}}, {'uniformBucketLevelAccess': {'enabled': 1}}):
            with self.assertRaises(ValueError): m.bucket_record({**BUCKET, 'iamConfiguration': value})
        false = copy.deepcopy(BUCKET); false['iamConfiguration']['uniformBucketLevelAccess']['enabled'] = False
        code, _, _, _, files = self.execute(replacements={5: false})
        self.assertEqual(code, 0)
        self.assertFalse(files['observations.json']['conditionalUploadGrantPrerequisiteObserved'])
        self.assertFalse(files['observations.json']['buildReady'])

    def test_object_generation_size_checksum_content_type_are_exact_and_metadata_only(self):
        for field in OBJECT:
            wrong = {**OBJECT, field: 'SENSITIVE_WRONG'}
            with self.assertRaises(ValueError): m.object_record(wrong)
            missing = copy.deepcopy(OBJECT); del missing[field]
            with self.assertRaises(ValueError): m.object_record(missing)
        for field, value in (('size', m.ZIP_SIZE), ('generation', int(m.SOURCE['generation'])),
                             ('metageneration', '0'), ('metageneration', True)):
            with self.assertRaises(ValueError): m.object_record({**OBJECT, field: value})
        for converter, good in ((m.bucket_record, BUCKET), (m.object_record, OBJECT)):
            value = {**copy.deepcopy(good), 'metadata': {'private': 'SENSITIVE'}, 'mediaLink': 'SENSITIVE'}
            self.assertNotIn('SENSITIVE', json.dumps(converter(value)))

    def test_actas_absent_is_not_grant_and_malformed_does_not_become_absence(self):
        for response in ({}, {'permissions': []}):
            code, _, _, _, files = self.execute(http_value=response)
            self.assertEqual(code, 0)
            self.assertFalse(files['observations.json']['callerAuthority']['actAsObserved'])
            self.assertFalse(files['observations.json']['callerAuthority']['permissionChangesAuthorized'])
        for bad in (None, [], {'permissions': None}, {'permissions': 'iam.serviceAccounts.actAs'},
                    {'permissions': ['iam.serviceAccounts.actAs'] * 2}, {'permissions': ['*']},
                    {'permissions': ['iam.serviceAccounts.getAccessToken']}, {'error': 'SENSITIVE'},
                    {'permissions': [], 'extra': 'SENSITIVE'}):
            with self.assertRaises(ValueError): m.actas_record(bad)

    def test_context_identity_and_credentials_malformed_stop_before_next_stage(self):
        for config in ({'auth': {'impersonate_service_account': 'SENSITIVE'}},
                       {'storage': {'additional_headers': 'SENSITIVE'}}, {'iam': None},
                       {'functions': {'region': 'SENSITIVE'}}, {'proxy': {'address': 'SENSITIVE'}}):
            code, out, calls, requests, _ = self.execute(replacements={2: config})
            self.assertEqual(code, 1); self.assertEqual(len(calls), 2); self.assertEqual(requests, [])
            self.assertIn('STOP|CONTEXT', out)
        for field in SA:
            code, out, calls, _, _ = self.execute(replacements={4: {**SA, field: 'SENSITIVE'}})
            self.assertEqual(code, 1); self.assertEqual(len(calls), 4); self.assertIn('STOP|BUILDER', out)
        for token in (b'', b'SENSITIVE\n', b'a' * 20, b'a' * 20 + b'\n\n', b'a' * 16383 + b'\n'):
            code, out, _, requests, _ = self.execute(replacements={7: token})
            self.assertEqual(code, 1); self.assertEqual(requests, []); self.assertIn('STOP|TOKEN', out)

    def test_claim_and_evidence_errors_do_not_produce_success_or_retry(self):
        for name, phase, count in (('attempt.claim', 'CLAIM', 0), ('observations.json', 'EVIDENCE', 7)):
            code, out, calls, requests, _ = self.execute(save_fault=name)
            self.assertEqual(code, 1); self.assertEqual(len(calls), count)
            self.assertEqual(len(requests), 0 if count == 0 else 1)
            self.assertIn('STOP|' + phase, out); self.assertNotIn('OBSERVATIONS_COMPLETE', out)
        raw = (ROOT / 'tools/package8-sdk14-source-access-review.py').read_text()
        self.assertIn('os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600', raw)
        self.assertIn("{p.name for p in ROOT.iterdir()} == {FILE}", raw)
        self.assertNotIn('upload.main(', raw); self.assertNotIn('upload.load(', raw)
        self.assertNotIn('unlink(', raw); self.assertNotIn('rmtree(', raw)

    def test_exact_receipt_content_and_reused_transport_pins(self):
        receipt_path = ROOT / 'PAL_CONTROL/PACKAGE_8_SDK14_SOURCE_UPLOAD_PASS_2026_10_18.json'
        raw = receipt_path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), '18930b6ea9b02f7c27419c193fab0151d8d2efa63eb8e71b9f87be1757a7fc24')
        receipt = json.loads(raw)['record']
        self.assertEqual(receipt['storageSource'], m.SOURCE)
        self.assertEqual(receipt['zipBytes'], m.ZIP_SIZE); self.assertEqual(receipt['zipSha256'], m.ZIP_SHA)
        payload = (ROOT / 'output/package8-sdk14-upload-a42fda1/source.zip').read_bytes()
        self.assertEqual(len(payload), m.ZIP_SIZE); self.assertEqual(hashlib.sha256(payload).hexdigest(), m.ZIP_SHA)
        self.assertEqual(base64.b64encode(hashlib.md5(payload).digest()).decode(), m.ZIP_MD5)
        code = (ROOT / 'tools/package8-sdk14-source-upload.py').read_bytes()
        self.assertEqual(len(code), m.UPLOAD_SIZE); self.assertEqual(hashlib.sha256(code).hexdigest(), m.UPLOAD_SHA)


if __name__ == '__main__': unittest.main()
