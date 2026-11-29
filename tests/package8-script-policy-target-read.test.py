import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / 'tools/package8-script-policy-target-read.py'
spec = importlib.util.spec_from_file_location('reader', PATH)
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
TOKEN = 'SENSITIVE_TEST_TOKEN_0123456789'


def fixture():
    return {'name': m.FUNCTION, 'state': 'FAILED', 'environment': 'GEN_2',
            'createTime': '2026-10-01T00:00:00Z', 'updateTime': '2026-10-20T00:00:00.123456Z',
            'buildConfig': {'runtime': 'nodejs22', 'entryPoint': m.FIRST,
                            'environmentVariables': {'GOOGLE_NODE_RUN_SCRIPTS': ''},
                            'serviceAccount': m.BUILDER,
                            'dockerRepository': f'projects/{m.PROJECT}/locations/us-central1/repositories/pal-p8-build-artifacts'},
            'serviceConfig': {**m.SERVICE, 'environmentVariables': dict(m.ENV)},
            'labels': dict(m.LABELS)}


class TargetReadTests(unittest.TestCase):
    def run_fake(self, failure=None, function=None, replace=None):
        commands, gets, saved = [], [], []
        values = [(m.ACCOUNT + '\n').encode(), b'{}', (TOKEN + '\n').encode()]
        class Fake:
            def claim(self):
                if failure == 'claim': raise ValueError('SENSITIVE')
            def command(self, args, cap):
                commands.append(args)
                if failure == len(commands): raise ValueError('SENSITIVE')
                return (replace or {}).get(len(commands), values[len(commands)-1])
            def parse(self, raw): return json.loads(raw)
            def context(self, value):
                if failure == 'context': raise ValueError('SENSITIVE')
            def get(self, token):
                gets.append(token)
                if failure == 'get': raise ValueError('SENSITIVE')
                return copy.deepcopy(function if function is not None else fixture())
            def save(self, value):
                if failure == 'save': raise ValueError('SENSITIVE')
                saved.append(copy.deepcopy(value))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = m.execute(Fake())
        self.assertEqual(err.getvalue(), '')
        self.assertNotIn('SENSITIVE', out.getvalue())
        self.assertNotIn(TOKEN, json.dumps(saved))
        return code, commands, gets, saved, out.getvalue()

    def test_exact_one_read_three_session_commands_and_no_build_authority(self):
        code, commands, gets, saved, out = self.run_fake()
        self.assertEqual(code, 0); self.assertEqual(len(commands), 3); self.assertEqual(gets, [TOKEN])
        for command in commands:
            self.assertIn('--project=' + m.PROJECT, command)
            self.assertIn('--account=' + m.ACCOUNT, command)
        record = saved[0]
        self.assertEqual(record['httpGets'], 1)
        self.assertEqual(record['metadata']['selectedConfigurationSha256'], m.digest(fixture()))
        self.assertFalse(record['metadata']['buildOrUpdateAuthorized'])
        self.assertEqual(set(record['metadata']['serviceFields'].values()), {'MATCH'})
        self.assertIn('TARGET_METADATA_READ_COMPLETE', out)

    def test_all_command_query_claim_and_evidence_failures_stop_no_retry(self):
        for failure in ('claim', 1, 2, 3, 'context', 'get', 'save'):
            code, commands, gets, saved, out = self.run_fake(failure=failure)
            self.assertEqual(code, 1); self.assertLessEqual(len(commands), 3); self.assertLessEqual(len(gets), 1)
            self.assertNotIn('TARGET_METADATA_READ_COMPLETE', out)
        for index, value in ((1, b'other@example.invalid\n'), (2, b'invalid-json'), (3, b'short\n')):
            code, commands, gets, _, _ = self.run_fake(replace={index: value})
            self.assertEqual(code, 1); self.assertEqual(len(commands), index); self.assertEqual(gets, [])

    def test_sensitive_arbitrary_values_never_printed_or_saved(self):
        value = fixture()
        value['serviceConfig']['environmentVariables']['SECRET'] = 'SENSITIVE_PASSWORD'
        value['serviceConfig']['environmentVariables']['FIREBASE_CONFIG'] = 'SENSITIVE_CONFIG'
        value['serviceConfig']['secretVolumes'] = [{'secret': 'SENSITIVE_SECRET'}]
        value['serviceConfig']['uri'] = 'https://SENSITIVE_URL'
        value['buildConfig']['source'] = {'storageSource': {'bucket': 'SENSITIVE_BUCKET'}}
        value['buildConfig']['workerPool'] = 'SENSITIVE_WORKER'
        value['stateMessages'] = [{'message': 'SENSITIVE_MESSAGE'}]
        value['labels']['SENSITIVE_NAME'] = 'SENSITIVE_VALUE'
        code, _, _, saved, _ = self.run_fake(function=value)
        self.assertEqual(code, 0)
        self.assertNotIn('SENSITIVE', json.dumps(saved))
        p = saved[0]['metadata']
        self.assertEqual(p['unknownEnvironmentFieldCount'], 1)
        self.assertEqual(p['unknownBuildFieldCount'], 1)
        self.assertEqual(p['unknownLabelCount'], 1)
        self.assertEqual(p['environmentFields']['FIREBASE_CONFIG'], 'MISMATCH')
        self.assertFalse(p['secretVolumesAbsentOrEmpty'])

    def test_absent_partial_complete_and_type_mismatch_are_distinct(self):
        value = fixture(); value['serviceConfig'] = {}
        p = m.project_metadata(value)
        self.assertEqual(set(p['serviceFields'].values()), {'ABSENT'})
        value['serviceConfig'] = {'maxInstanceCount': True}
        p = m.project_metadata(value)
        self.assertEqual(p['serviceFields']['maxInstanceCount'], 'MISMATCH')
        for state in ('UNKNOWN', 'ACTIVE', 'DEPLOYING', 'DELETING'):
            p = m.project_metadata({**fixture(), 'state': state})
            self.assertEqual(p['state'], state)
            self.assertFalse(p['buildOrUpdateAuthorized'])
        a = m.project_metadata(fixture())
        value = fixture(); value['serviceConfig']['timeoutSeconds'] = 31
        self.assertNotEqual(a['selectedConfigurationSha256'], m.project_metadata(value)['selectedConfigurationSha256'])

    def test_foreign_malformed_or_oversized_metadata_stops_without_contents(self):
        for key, val in (('name', 'SENSITIVE_OTHER_PROJECT'), ('state', 'SENSITIVE_STATE'),
                         ('buildConfig', []), ('serviceConfig', None), ('labels', []),
                         ('updateTime', 'SENSITIVE_DATE')):
            with self.assertRaises(ValueError): m.project_metadata({**fixture(), key: val})
        with self.assertRaises(ValueError):
            m.project_metadata({**fixture(), 'large': 'x' * 262144})
        with self.assertRaises(ValueError):
            m.project_metadata({**fixture(), 'serviceConfig': {'environmentVariables': []}})

    def test_real_adapter_exact_get_context_and_private_create_only_evidence(self):
        adapter = m.IO.__new__(m.IO); adapter.claimed = True
        class Upload:
            @staticmethod
            def http_once(*args):
                self.assertEqual(args, ('cloudfunctions.googleapis.com', '/v2/' + m.FUNCTION,
                                        None, {'Authorization': 'Bearer ' + TOKEN}, 'GET'))
                return {}, json.dumps(fixture()).encode()
            @staticmethod
            def parse(raw): return json.loads(raw)
        adapter.upload = Upload()
        self.assertEqual(adapter.get(TOKEN), fixture())
        for name, (size, digest) in m.PINS.items():
            raw = (ROOT / 'tools' / name).read_bytes()
            self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (size, digest))
        raw = PATH.read_text()
        for forbidden in ("'PATCH'", "'PUT'", "'POST'", 'unlink(', 'rmtree(', 'logging.googleapis.com', 'cloudbuild.googleapis.com'):
            self.assertNotIn(forbidden, raw)
        self.assertIn('os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600', raw)
        self.assertIn('not os.path.lexists(ROOT / RESULT)', raw)
        adapter.claimed = False
        with self.assertRaises(ValueError): adapter.get(TOKEN)

    def test_transfer_is_hash_gated_deterministic_without_local_execution(self):
        import ast
        import base64
        import gzip
        path = ROOT / 'tools/package8-script-policy-target-transfer.py'
        spec = importlib.util.spec_from_file_location('transfer', path)
        transfer = importlib.util.module_from_spec(spec); spec.loader.exec_module(transfer)
        raw = PATH.read_bytes()
        command = transfer.prepare(raw)
        self.assertEqual(command, transfer.prepare(raw))
        tree = ast.parse(command.split('\n', 1)[1].rsplit('P8_TARGET_READ_ONCE\n', 1)[0])
        payloads = [n.args[0].value for n in ast.walk(tree) if isinstance(n, ast.Call)
                    and isinstance(n.func, ast.Attribute) and n.func.attr == 'b64decode']
        self.assertEqual(len(payloads), 1)
        self.assertEqual(gzip.decompress(base64.b64decode(payloads[0], validate=True)), raw)
        self.assertIn(transfer.SHA, command)
        self.assertEqual(command.count("code=scope['main']()"), 1)
        for bad in (b'', raw + b'\r', raw.replace(b'createEmployeeLinkPendingV1', b'foreignFunction')):
            with self.assertRaises(ValueError): transfer.prepare(bad)


if __name__ == '__main__':
    unittest.main()
