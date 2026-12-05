"""Focused offline tests of the configured real flow; no cloud or file writes."""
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
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


s = load('successor', 'tools/package8-script-policy-source-read.py')
old = load('old_tests', 'tests/package8-sdk14-source-read-grants.test.py')
RAW = (ROOT / 'tools' / s.BASE.name).read_bytes()


def before_policy():
    result = old.policy('upload')
    result['bindings'].append(old.m.binding('upload'))
    result['auditConfigs'] = [{'service': 'allServices', 'auditLogConfigs': [{'logType': 'DATA_READ'}]}]
    return result


class SuccessorTests(unittest.TestCase):
    def run_fake(self, cli_fault=0, http_fault=0, replace_cli=None, replace_http=None,
                 save_fault=None, file_fault=False, baseline=None):
        m = s.configure(RAW)
        review = load('fresh_review', 'tools/package8-sdk14-source-access-review.py')
        obj = {**old.OBJECT, 'name': s.SOURCE['object'], 'generation': s.SOURCE['generation'],
               'size': str(s.ZIP_SIZE), 'md5Hash': s.ZIP_MD5}
        values = [(m.ACCOUNT + '\n').encode(), {},
                  {'projectId': m.PROJECT, 'projectNumber': m.NUMBER, 'lifecycleState': 'ACTIVE'},
                  old.SA, [], old.bucket('upload'), obj, (old.TOKEN + '\n').encode(), old.SA, []]
        calls, requests, files = [], [], {}
        state = copy.deepcopy(baseline if baseline is not None else before_policy())
        synthetic_pin = hashlib.sha256(m.canonical(before_policy())).hexdigest()

        def command(args, cap):
            calls.append(args); i = len(calls)
            if i == cli_fault: raise ValueError('SENSITIVE_CLI')
            value = copy.deepcopy((replace_cli or {}).get(i, values[i - 1]))
            return value if type(value) is bytes else json.dumps(value).encode()

        def http(host, path, body, headers, method):
            nonlocal state
            requests.append((host, path, body, headers, method)); i = len(requests)
            if i == http_fault: raise ValueError('SENSITIVE_HTTP')
            if method == 'PUT':
                submitted = old.upload.parse(body)
                self.assertEqual(submitted['etag'], state['etag'])
                state = copy.deepcopy(submitted); state['etag'] = 'AQAC'
            value = copy.deepcopy((replace_http or {}).get(i, state))
            return {}, value if type(value) is bytes else json.dumps(value).encode()

        def save(name, value):
            if name == save_fault: raise ValueError('SENSITIVE_FILE')
            self.assertNotIn(name, files); files[name] = copy.deepcopy(value)

        def pinned(path, size, digest):
            if file_fault: raise ValueError('SENSITIVE_PIN')
            raw = m.canonical(files[path.name]) + b'\n'
            self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (size, digest))
            return raw

        out, err = io.StringIO(), io.StringIO()
        # Only the real production policy digest is replaced by a synthetic one;
        # its independent binding to the preserved real receipt is tested below.
        with patch.object(s, 'PRIOR_POLICY_SHA', synthetic_pin), \
             patch.object(m, 'load_pinned_dependencies', return_value=(
                 review, old.upload, old.base, old.context, SimpleNamespace(command=command))), \
             patch.object(old.upload, 'http_once', side_effect=http), \
             patch.object(old.upload, 'read_pinned', side_effect=pinned), \
             patch.object(m, 'save', side_effect=save), \
             patch.object(m.sys, 'argv', ['runner', '--grant-exact-source-read-once']), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = m.main()
        self.assertEqual(err.getvalue(), '')
        self.assertNotIn('SENSITIVE', out.getvalue())
        self.assertNotIn(old.TOKEN, json.dumps(files))
        self.assertEqual(review.SOURCE, s.SOURCE)
        self.assertEqual(review.ZIP_SHA, s.ZIP_SHA)
        return code, out.getvalue(), calls, requests, files

    def test_exact_one_object_grant_preserves_old_binding_audits_etag(self):
        code, out, calls, requests, files = self.run_fake()
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 10)
        self.assertEqual([r[4] for r in requests], ['GET', 'PUT', 'GET', 'GET'])
        self.assertEqual(len(files), 6)
        m = s.configure(RAW)
        for host, path, body, headers, method in requests:
            self.assertEqual(host, 'storage.googleapis.com')
            self.assertEqual(path, '/storage/v1/b/' + s.SOURCE['bucket'] + '/iam' +
                             ('?optionsRequestedPolicyVersion=3' if method == 'GET' else ''))
            self.assertEqual(headers['Authorization'], 'Bearer ' + old.TOKEN)
        submitted = old.upload.parse(requests[1][2])
        self.assertEqual(submitted, {**before_policy(), 'bindings': before_policy()['bindings'] + [m.binding('upload')]})
        self.assertEqual(m.TARGETS, {'upload': (s.SOURCE['bucket'], (s.SOURCE['object'],))})
        for args in calls:
            self.assertEqual(args[0], m.GCLOUD)
            self.assertIn('--project=' + m.PROJECT, args)
            self.assertFalse(set(args) & {'delete', 'deploy', 'cp', 'cat', 'set-iam-policy', 'create'})
        self.assertIn('#' + s.SOURCE['generation'], calls[6][4])
        self.assertIn('P8_SOURCE_READ_COMPLETE', out)
        receipt = files['receipt.json']
        self.assertEqual(len(receipt['addedBindings']), 1)
        self.assertEqual(receipt['source']['storageSource'], s.SOURCE)
        for field in ('buildReady', 'deploymentPerformed', 'effectiveBuilderAccessVerified', 'managedCopyVerified', 'callerGrantAdded'):
            self.assertIs(receipt[field], False)

    def test_all_cli_and_http_failure_positions_no_retry_or_sensitive_output(self):
        for i in range(1, 11):
            for fault in ({'cli_fault': i}, {'replace_cli': {i: b'SENSITIVE_BAD_JSON'}}):
                code, out, calls, requests, files = self.run_fake(**fault)
                self.assertEqual(code, 1); self.assertEqual(len(calls), i)
                self.assertEqual(len(requests), 0 if i <= 8 else 4)
                self.assertNotIn('receipt.json', files)
        for i in range(1, 5):
            for fault in ({'http_fault': i}, {'replace_http': {i: b'SENSITIVE_BAD_JSON'}}):
                code, out, calls, requests, files = self.run_fake(**fault)
                self.assertEqual(code, 1); self.assertEqual(len(requests), i)
                self.assertLessEqual(sum(r[4] == 'PUT' for r in requests), 1)
                self.assertIn('PRESERVE_NO_RETRY', out)
                self.assertNotIn('receipt.json', files)

    def test_full_policy_drift_or_preexisting_success_stops_before_write(self):
        good = before_policy()
        cases = [{**good, 'etag': 'CHANGED'}, {**good, 'version': 1},
                 {**good, 'extra': 'unknown'}, {**good, 'bindings': good['bindings'][:-1]},
                 {**good, 'bindings': good['bindings'] + [s.configure(RAW).binding('upload')]},
                 {**good, 'auditConfigs': []}]
        for value in cases:
            code, out, _, requests, _ = self.run_fake(baseline=value)
            self.assertEqual(code, 1)
            self.assertEqual([r[4] for r in requests], ['GET'])
            self.assertIn('STOP|POLICY_UPLOAD', out)
        # Even a mistakenly repinned policy cannot permit broad existing builder
        # authority or collide with the new title.
        m = s.configure(RAW)
        for extra in ({'role': 'roles/storage.objectAdmin', 'members': [m.MEMBER]},
                      {**m.binding('upload'), 'members': ['user:other@example.invalid']}):
            bad = copy.deepcopy(good); bad['bindings'].append(extra)
            with patch.object(s, 'PRIOR_POLICY_SHA', hashlib.sha256(m.canonical(bad)).hexdigest()):
                with self.assertRaises(ValueError): m.propose(bad, 'upload', old.base)

    def test_metadata_identity_keys_context_drift_prevents_put(self):
        for index, value in ((4, {**old.SA, 'uniqueId': 'wrong'}), (5, [{'name': 'key'}]),
                             (6, {**old.bucket('upload'), 'projectNumber': 'wrong'}),
                             (7, old.OBJECT), (8, b'short\n'),
                             (2, {'auth': {'impersonate_service_account': 'wrong'}})):
            code, _, calls, requests, _ = self.run_fake(replace_cli={index: value})
            self.assertEqual(code, 1); self.assertEqual(len(calls), index); self.assertEqual(requests, [])
        obj = {**old.OBJECT, 'name': s.SOURCE['object'], 'generation': s.SOURCE['generation'],
               'size': str(s.ZIP_SIZE), 'md5Hash': s.ZIP_MD5}
        for key in obj:
            code, _, _, requests, _ = self.run_fake(replace_cli={7: {**obj, key: None}})
            self.assertEqual(code, 1); self.assertEqual(requests, [])

    def test_response_and_both_readbacks_preserve_every_policy_field(self):
        expected = before_policy()
        expected['bindings'].append(s.configure(RAW).binding('upload'))
        bads = []
        for field in ('role', 'members', 'condition'):
            bad = copy.deepcopy(expected); bad['bindings'][-1][field] = None; bads.append(bad)
        bad = copy.deepcopy(expected); bad['bindings'].pop(0); bads.append(bad)
        bad = copy.deepcopy(expected); bad['bindings'][-2]['condition']['expression'] = 'true'; bads.append(bad)
        bad = copy.deepcopy(expected); bad['auditConfigs'] = []; bads.append(bad)
        for index in (2, 3, 4):
            for bad in bads:
                code, _, _, requests, files = self.run_fake(replace_http={index: bad})
                self.assertEqual(code, 1); self.assertEqual(len(requests), index)
                self.assertNotIn('receipt.json', files)

    def test_claim_saved_request_and_evidence_failures_stop(self):
        for filename in ('attempt.claim', 'upload-before.json', 'upload-proposed.json',
                         'upload-response.json', 'upload-after.json', 'receipt.json'):
            code, out, calls, requests, _ = self.run_fake(save_fault=filename)
            self.assertEqual(code, 1); self.assertNotIn('P8_SOURCE_READ_COMPLETE', out)
            if filename == 'attempt.claim': self.assertEqual(calls, []); self.assertEqual(requests, [])
        code, out, _, requests, _ = self.run_fake(file_fault=True)
        self.assertEqual(code, 1); self.assertEqual([r[4] for r in requests], ['GET'])
        self.assertIn('STOP|FILE_UPLOAD', out)

    def test_production_pins_match_receipts_and_zip_not_synthetic_baseline(self):
        prior = json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_SOURCE_READ_GRANTS_PASS_2026_10_19.json').read_bytes())
        new = json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_SCRIPT_POLICY_UPLOAD_PASS_2026_10_20.json').read_bytes())['receipt']
        self.assertEqual(s.PRIOR_POLICY_SHA, prior['record']['policySha256']['upload'])
        self.assertEqual(s.SOURCE, new['storageSource'])
        self.assertEqual(s.ZIP_SHA, new['zipSha256'])
        raw = (ROOT / 'output/package8-script-policy-3139c79/source.zip').read_bytes()
        self.assertEqual(len(raw), s.ZIP_SIZE)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), s.ZIP_SHA)
        self.assertEqual(base64.b64encode(hashlib.md5(raw).digest()).decode(), s.ZIP_MD5)
        self.assertEqual(old.m.binding('upload'), prior['record']['addedBindings'][0]['binding'])
        for bad in (b'', RAW + b'\r', RAW.replace(b'objectViewer', b'objectAdmin')):
            with self.assertRaises(ValueError): s.configure(bad)

    def test_binding_is_exact_name_only_and_no_managed_target(self):
        m = s.configure(RAW); binding = m.binding('upload')
        self.assertEqual(binding['role'], 'roles/storage.objectViewer')
        self.assertEqual(binding['members'], [m.MEMBER])
        self.assertEqual(binding['condition']['title'], s.TITLE)
        self.assertEqual(binding['condition']['expression'],
                         'resource.type == "storage.googleapis.com/Object" && (resource.name == ' +
                         json.dumps('projects/_/buckets/' + s.SOURCE['bucket'] + '/objects/' + s.SOURCE['object']) + ')')
        with self.assertRaises(ValueError): m.binding('managed')
        self.assertEqual(m.ROOT, s.ROOT); self.assertEqual(m.FILE, s.FILE)
        self.assertEqual(m.BASE_SHA, old.m.BASE_SHA)
        self.assertEqual(m.REVIEW_SHA, old.m.REVIEW_SHA)

    def test_transfer_payload_roundtrip_exact_destination_and_bootstrap(self):
        import ast
        import gzip
        transfer = load('transfer', 'tools/package8-script-policy-source-read-transfer.py')
        raw = (ROOT / 'tools' / s.FILE).read_bytes()
        command = transfer.prepare(raw)
        self.assertEqual(command, transfer.prepare(raw))
        body = command.split('\n', 1)[1].rsplit('P8_POLICY_SOURCE_READ_TRANSFER\n', 1)[0]
        tree = ast.parse(body)
        payloads = [node.args[0].value for node in ast.walk(tree)
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'b64decode' and isinstance(node.args[0], ast.Constant)]
        self.assertEqual(len(payloads), 1)
        self.assertEqual(gzip.decompress(base64.b64decode(payloads[0], validate=True)), raw)
        self.assertIn("root=parent/" + repr(s.ROOT.name), command)
        self.assertIn("req(not os.path.lexists(root))", command)
        self.assertIn("name=" + repr(s.FILE), command)
        self.assertIn(s.BASE_SHA, command)
        self.assertIn("prior=parent/" + repr(s.BASE.parent.name), command)
        self.assertLess(command.index("verified(prior/'package8-sdk14-source-read-grants.py'"),
                        command.index('root.mkdir'))
        self.assertIn("os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600", command)
        for forbidden in ('unlink(', 'rmtree(', 'print-access-token', 'subprocess', 'requests.', 'exec('):
            self.assertNotIn(forbidden, command)
        for bad in (raw + b'\r', b'', raw.replace(b'bc7c6a68', b'bc7c6a69')):
            with self.assertRaises(ValueError): transfer.prepare(bad)


if __name__ == '__main__':
    unittest.main()
