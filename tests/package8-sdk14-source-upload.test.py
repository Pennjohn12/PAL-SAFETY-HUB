"""Offline mocked transport; no credentials, CLI, network, extraction or cleanup."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def module(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / file)
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value


m = module('upload', 'package8-sdk14-source-upload.py')
p = module('prepare', 'package8-sdk14-prepare-upload.py')
RAW = (p.FROZEN / 'source.tgz').read_bytes()
MANIFEST = (p.FROZEN / 'manifest.json').read_bytes()
ZIP, RECEIPT = p.prepare(RAW, MANIFEST)
TARGET = {'uploadUrl': 'https://storage.googleapis.com/synthetic-upload-bucket/fixed/source.zip?GoogleAccessId=test&Expires=2000000000&Signature=synthetic',
          'storageSource': {'bucket': 'synthetic-upload-bucket', 'object': 'fixed/source.zip', 'generation': '0'}}
HEADERS = {'x-goog-generation': ['123'], 'etag': ['"' + hashlib.md5(ZIP).hexdigest() + '"']}


class UploadTests(unittest.TestCase):
    def execute(self, fail=None, target=None, headers=None, config=None, save_fail=None):
        calls, http, saved = [], [], {}
        def command(args, cap):
            calls.append((args, cap))
            if fail == len(calls):
                raise ValueError('sensitive token/email/path')
            return [b'jvpanettiere@gmail.com\n', json.dumps(config or {}).encode(),
                    b'{"projectId":"pal-safety-hub-staging","projectNumber":"353920863212","lifecycleState":"ACTIVE"}',
                    b'ya29.synthetic-secret-token-value\n'][len(calls) - 1]
        def request(*args):
            http.append(args)
            if fail == 4 + len(http):
                raise ValueError('signed secret URL')
            return ({}, json.dumps(target or TARGET).encode()) if len(http) == 1 else (headers or HEADERS, b'')
        def save(name, value):
            if name == save_fail or name in saved:
                raise ValueError('write failed sensitive path')
            saved[name] = copy.deepcopy(value)
        context = types.SimpleNamespace(require_standard_context=lambda value: None)
        transport = types.SimpleNamespace(command=command)
        out = io.StringIO()
        with patch.object(m, 'load', return_value=(context, transport, ZIP)), patch.object(m, 'save', side_effect=save), \
             patch.object(m, 'http_once', side_effect=request), patch.object(m.sys, 'argv', ['runner', '--upload-reviewed-source-once']), \
             contextlib.redirect_stdout(out):
            code = m.main()
        return code, out.getvalue(), calls, http, saved

    def test_frozen_payload_determinism_and_existing_checker(self):
        self.assertEqual(p.prepare(RAW, MANIFEST), (ZIP, RECEIPT))
        self.assertEqual(len(ZIP), m.ZIP_SIZE)
        self.assertEqual(hashlib.sha256(ZIP).hexdigest(), m.ZIP_SHA)
        self.assertEqual(p.checker().verify_upload(ZIP)['members'], 17)
        self.assertFalse(RECEIPT['uploaded'])
        self.assertNotIn('firebase.employee-link.staging.json', [e['path'] for e in RECEIPT['members']])
        for raw, manifest in [(RAW + b'x', MANIFEST), (RAW, MANIFEST + b' '), (b'', MANIFEST)]:
            with self.assertRaises(ValueError): p.prepare(raw, manifest)

    def test_exact_sequence_no_bearer_on_put_no_secret_evidence(self):
        code, out, calls, http, saved = self.execute()
        self.assertEqual(code, 0); self.assertEqual(len(calls), 4); self.assertEqual(len(http), 2)
        self.assertEqual([args[1:3] for args, cap in calls], [['auth', 'list'], ['config', 'list'],
                                                            ['projects', 'describe'], ['auth', 'print-access-token']])
        for args, cap in calls:
            self.assertIn('--project=' + m.PROJECT, args)
        self.assertEqual(http[0][:3], (m.API_HOST, m.API_PATH, b'{"environment":"GEN_2"}'))
        self.assertEqual(http[0][4], 'POST'); self.assertIn('Authorization', http[0][3])
        self.assertEqual(http[1][0], 'storage.googleapis.com'); self.assertEqual(http[1][2], ZIP)
        self.assertEqual(http[1][3], {'Content-Type': 'application/zip', 'Content-Length': str(m.ZIP_SIZE)})
        self.assertEqual(http[1][4], 'PUT')
        self.assertEqual(set(saved), {'attempt.claim', 'upload-receipt.json'})
        self.assertEqual(saved['upload-receipt.json']['storageSource']['generation'], '123')
        self.assertFalse(saved['upload-receipt.json']['managedCopyVerified'])
        self.assertFalse(saved['upload-receipt.json']['independentObjectReadback'])
        for secret in ('ya29.', 'Signature=', 'uploadUrl', 'Bearer', 'sensitive'):
            self.assertNotIn(secret, out + json.dumps(saved))

    def test_every_command_http_failure_stops_without_retry_or_raw_output(self):
        phases = ['ACCOUNT', 'CONTEXT', 'PROJECT', 'TOKEN', 'GENERATE', 'PUT']
        for fail, phase in enumerate(phases, 1):
            code, out, calls, http, saved = self.execute(fail=fail)
            self.assertEqual(code, 1); self.assertEqual(len(calls) + len(http), fail)
            self.assertIn('P8_SOURCE_UPLOAD_STOP|' + phase, out)
            self.assertNotIn('sensitive', out); self.assertNotIn('signed secret', out)
            self.assertNotIn('upload-receipt.json', saved)

    def test_claim_and_receipt_failure_are_preserved(self):
        code, out, calls, http, saved = self.execute(save_fail='attempt.claim')
        self.assertEqual(code, 1); self.assertEqual(calls + http, [])
        code, out, calls, http, saved = self.execute(save_fail='upload-receipt.json')
        self.assertEqual(code, 1); self.assertEqual(len(http), 2)
        self.assertIn('STOP|RECEIPT', out); self.assertIn('POST=1|PUT=1', out)

    def test_url_schema_and_credentials_fail_closed(self):
        for url in [TARGET['uploadUrl'].replace('https:', 'http:'),
                    TARGET['uploadUrl'].replace('storage.googleapis.com', 'storage.googleapis.com.attacker.invalid'),
                    TARGET['uploadUrl'].replace('storage.googleapis.com', 'user@storage.googleapis.com'),
                    TARGET['uploadUrl'].replace('storage.googleapis.com', 'storage.googleapis.com:443'),
                    TARGET['uploadUrl'].replace('/fixed/', '/other/'), TARGET['uploadUrl'] + '#fragment',
                    TARGET['uploadUrl'] + '&acl=public-read', TARGET['uploadUrl'] + '&Signature=duplicate',
                    TARGET['uploadUrl'] + '\nSECRET']:
            bad = copy.deepcopy(TARGET); bad['uploadUrl'] = url
            with self.assertRaises(ValueError): m.upload_target(bad)
        for key, value in [('generation', '1'), ('generation', 0), ('object', '../source.zip'),
                           ('object', 'source.zip?secret'), ('bucket', 'bad..bucket'), ('extra', 'secret')]:
            bad = copy.deepcopy(TARGET); bad['storageSource'][key] = value
            with self.assertRaises(ValueError): m.upload_target(bad)
        with self.assertRaises(ValueError): m.parse(b'{"uploadUrl":"one","uploadUrl":"two"}')
        bad = copy.deepcopy(TARGET); bad['storageSource']['generation'] = '17'
        code, out, calls, http, saved = self.execute(target=bad)
        self.assertEqual(len(http), 1); self.assertIn('STOP|SIGNED_TARGET', out)

    def test_v4_and_virtual_host_exact_binding(self):
        v4 = copy.deepcopy(TARGET)
        v4['uploadUrl'] = ('https://synthetic-upload-bucket.storage.googleapis.com/fixed/source.zip?'
                           'X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=synthetic&'
                           'X-Goog-Date=20261018T000000Z&X-Goog-Expires=3600&'
                           'X-Goog-SignedHeaders=content-type%3Bhost&X-Goog-Signature=ab12')
        self.assertEqual(m.upload_target(v4)[2], {'bucket': 'synthetic-upload-bucket', 'object': 'fixed/source.zip'})
        v4['uploadUrl'] = v4['uploadUrl'].replace('content-type%3Bhost', 'authorization%3Bhost')
        with self.assertRaises(ValueError): m.upload_target(v4)

    def test_missing_or_wrong_generation_checksum_never_credits(self):
        for headers in [{}, {'etag': HEADERS['etag']}, {'x-goog-generation': ['0'], 'etag': HEADERS['etag']},
                        {'x-goog-generation': ['1', '2'], 'etag': HEADERS['etag']},
                        {'x-goog-generation': ['1'], 'etag': ['"wrong"']},
                        {'x-goog-generation': ['1'], 'etag': HEADERS['etag'] * 2}]:
            with self.assertRaises(ValueError): m.upload_receipt(headers, b'', TARGET['storageSource'], ZIP)
        with self.assertRaises(ValueError): m.upload_receipt(HEADERS, b'unexpected', TARGET['storageSource'], ZIP)

    def test_real_http_helper_one_request_tls_no_redirect_and_bounded_body(self):
        for status, body in [(200, b''), (302, b''), (200, b'x' * (m.CAP + 1)), (403, b'sensitive')]:
            response = unittest.mock.Mock(status=status)
            response.getheaders.return_value = [('ETag', '"x"')]; response.read.return_value = body
            connection = unittest.mock.Mock(); connection.getresponse.return_value = response
            with patch.object(m.http.client, 'HTTPSConnection', return_value=connection) as constructor:
                if status == 200 and not body:
                    self.assertEqual(m.http_once('storage.googleapis.com', '/test', b'zip', {}, 'PUT'), ({'etag': ['"x"']}, b''))
                else:
                    with self.assertRaises(ValueError): m.http_once('storage.googleapis.com', '/test', b'zip', {}, 'PUT')
                self.assertEqual(constructor.call_count, 1); self.assertEqual(connection.request.call_count, 1)
                connection.close.assert_called_once()
                response.read.assert_called_once_with(m.CAP + 1)

    def test_storage_override_stops_before_token_and_mutations(self):
        code, out, calls, http, saved = self.execute(config={'storage': {'custom': 'sensitive'}})
        self.assertEqual(code, 1); self.assertEqual(len(calls), 2); self.assertEqual(http, [])
        self.assertIn('STOP|CONTEXT', out); self.assertNotIn('sensitive', out)


if __name__ == '__main__':
    unittest.main()
