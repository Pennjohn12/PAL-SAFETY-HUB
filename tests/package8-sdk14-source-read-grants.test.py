"""Offline synthetic protocol tests; no CLI, credentials, network or cleanup."""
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


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / filename)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


m = load('grants', 'package8-sdk14-source-read-grants.py')
base = load('base', 'package8-sdk14-builder-base-access.py')
review = load('review', 'package8-sdk14-source-access-review.py')
upload = load('upload', 'package8-sdk14-source-upload.py')
context = load('context', 'package8-sdk14-build-context.py')
TOKEN = 'SENSITIVE_FAKE_TOKEN_0123456789'
SA = {'name': 'projects/' + m.PROJECT + '/serviceAccounts/' + m.BUILDER,
      'email': m.BUILDER, 'projectId': m.PROJECT, 'uniqueId': m.UID, 'disabled': False}
OBJECT = {'bucket': review.SOURCE['bucket'], 'name': review.SOURCE['object'],
          'generation': review.SOURCE['generation'], 'metageneration': '1', 'size': str(review.ZIP_SIZE),
          'md5Hash': review.ZIP_MD5, 'contentType': 'application/zip'}


def bucket(target):
    return {'name': m.TARGETS[target][0], 'projectNumber': m.NUMBER, 'location': 'US-CENTRAL1',
            'metageneration': '1', 'iamConfiguration': {'uniformBucketLevelAccess': {'enabled': True}}}


def policy(target):
    return {'version': 3, 'kind': 'storage#policy',
            'resourceId': 'projects/_/buckets/' + m.TARGETS[target][0], 'etag': 'AQAB',
            'bindings': [{'role': 'roles/storage.legacyBucketOwner', 'members': ['projectOwner:' + m.PROJECT]},
                         {'role': 'roles/storage.objectViewer', 'members': ['serviceAccount:other@example.invalid'],
                          'condition': {'title': 'unrelated', 'expression': 'resource.name == "unchanged"'}}]}


class SourceReadTests(unittest.TestCase):
    def run_fake(self, cli_fault=0, http_fault=0, replace_cli=None, replace_http=None,
                 save_fault=None, file_fault=False):
        values = [(m.ACCOUNT + '\n').encode(), {},
                  {'projectId': m.PROJECT, 'projectNumber': m.NUMBER, 'lifecycleState': 'ACTIVE'},
                  SA, [], bucket('upload'), bucket('managed'), OBJECT, (TOKEN + '\n').encode(), SA, []]
        calls = []; requests = []; files = {}; state = {t: policy(t) for t in m.TARGETS}
        def command(args, cap):
            calls.append((args, cap)); i = len(calls)
            if i == cli_fault: raise ValueError('SENSITIVE_CLI')
            value = copy.deepcopy((replace_cli or {}).get(i, values[i - 1]))
            return value if type(value) is bytes else json.dumps(value).encode()
        def http(host, path, body, headers, method):
            requests.append((host, path, body, headers, method)); i = len(requests)
            if i == http_fault: raise ValueError('SENSITIVE_HTTP')
            target = next(t for t in m.TARGETS if path.startswith('/storage/v1/b/' + m.TARGETS[t][0] + '/iam'))
            if method == 'PUT':
                submitted = upload.parse(body)
                self.assertEqual(submitted['etag'], state[target]['etag'])
                state[target] = copy.deepcopy(submitted); state[target]['etag'] = 'AQAC'
            value = copy.deepcopy((replace_http or {}).get(i, state[target]))
            return {}, value if type(value) is bytes else json.dumps(value).encode()
        def save(name, value):
            if name == save_fault: raise ValueError('SENSITIVE_FILE')
            self.assertNotIn(name, files); files[name] = copy.deepcopy(value)
        def pinned(path, size, digest):
            if file_fault: raise ValueError('SENSITIVE_PIN')
            raw = m.canonical(files[path.name]) + b'\n'
            self.assertEqual((size, digest), (len(raw), hashlib.sha256(raw).hexdigest()))
            return raw
        out = io.StringIO(); err = io.StringIO()
        with patch.object(m, 'load', return_value=(review, upload, base, context, SimpleNamespace(command=command))), \
             patch.object(upload, 'http_once', side_effect=http), patch.object(upload, 'read_pinned', side_effect=pinned), \
             patch.object(m, 'save', side_effect=save), \
             patch.object(m.sys, 'argv', ['runner', '--grant-exact-source-read-once']), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = m.main()
        self.assertEqual(err.getvalue(), ''); self.assertNotIn('SENSITIVE', out.getvalue())
        self.assertNotIn(TOKEN, json.dumps(files))
        return result, out.getvalue(), calls, requests, files

    def test_exact_two_etag_puts_full_preservation_and_no_caller_or_base_grants(self):
        code, out, calls, requests, files = self.run_fake()
        self.assertEqual(code, 0); self.assertEqual(len(calls), 11); self.assertEqual(len(requests), 7)
        self.assertEqual([r[4] for r in requests], ['GET', 'GET', 'PUT', 'GET', 'PUT', 'GET', 'GET'])
        for host, path, body, headers, method in requests:
            self.assertEqual(host, 'storage.googleapis.com')
            self.assertEqual(headers['Authorization'], 'Bearer ' + TOKEN)
            if method == 'GET':
                self.assertTrue(path.endswith('/iam?optionsRequestedPolicyVersion=3')); self.assertIsNone(body)
            else:
                target = 'upload' if m.TARGETS['upload'][0] in path else 'managed'
                expected = m.propose(policy(target), target, base)
                self.assertEqual(upload.parse(body), expected)
                self.assertEqual(expected['bindings'][:-1], policy(target)['bindings'])
                self.assertEqual(expected['etag'], policy(target)['etag'])
        for args, _ in calls:
            self.assertEqual(args[0], m.GCLOUD); self.assertIn('--project=' + m.PROJECT, args)
            self.assertFalse(set(args) & {'set-iam-policy', 'add-iam-policy-binding', 'deploy', 'create', 'delete', 'cp', 'cat'})
        for args, _ in calls[1:]: self.assertIn('--account=' + m.ACCOUNT, args)
        self.assertIn('#' + review.SOURCE['generation'], calls[7][0][4])
        self.assertEqual(set(files), {'attempt.claim', 'receipt.json'} | {
            t + '-' + s + '.json' for t in m.TARGETS for s in ('before', 'proposed', 'response', 'after')})
        self.assertIn('P8_SOURCE_READ_COMPLETE', out)
        record = files['receipt.json']
        for key in ('callerGrantAdded', 'effectiveBuilderAccessVerified', 'managedCopyVerified', 'buildReady', 'deploymentPerformed'):
            self.assertIs(record[key], False)
        self.assertIs(record['nameScopeIncludesVersions'], True)

    def test_every_cli_failure_stops_no_retry_and_no_raw_output(self):
        for i in range(1, 12):
            for kwargs in ({'cli_fault': i}, {'replace_cli': {i: b'SENSITIVE_INVALID_JSON'}}):
                code, out, calls, requests, files = self.run_fake(**kwargs)
                self.assertEqual(code, 1); self.assertEqual(len(calls), i)
                self.assertNotIn('receipt.json', files); self.assertNotIn('P8_SOURCE_READ_COMPLETE', out)
                self.assertEqual(len(requests), 0 if i <= 9 else 7)

    def test_every_http_failure_or_malformed_response_stops_including_partial_success(self):
        for i in range(1, 8):
            for kwargs in ({'http_fault': i}, {'replace_http': {i: b'SENSITIVE_INVALID_JSON'}}):
                code, out, calls, requests, files = self.run_fake(**kwargs)
                self.assertEqual(code, 1); self.assertEqual(len(requests), i)
                self.assertEqual(len(calls), 9); self.assertNotIn('receipt.json', files)
                self.assertIn('PRESERVE_NO_RETRY', out)
                self.assertLessEqual(sum(r[4] == 'PUT' for r in requests), 2)
        code, out, _, requests, files = self.run_fake(http_fault=5)
        self.assertIn('upload-after.json', files); self.assertNotIn('managed-after.json', files)
        self.assertIn('STOP|SET_MANAGED', out)

    def test_exact_name_condition_scope_and_receipt_provenance(self):
        expected = json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_SOURCE_SCOPE_PASS_2026_10_18.json').read_bytes())
        # Binding names are explicit, not sourced from mutable remote JSON.
        text = json.dumps(expected)
        for target, (name, objects) in m.TARGETS.items():
            b = m.binding(target); expr = b['condition']['expression']
            self.assertEqual(b['role'], 'roles/storage.objectViewer'); self.assertEqual(b['members'], [m.MEMBER])
            self.assertTrue(expr.startswith('resource.type == "storage.googleapis.com/Object" && ('))
            self.assertEqual(expr.count('resource.name == '), len(objects))
            for obj in objects:
                self.assertIn(json.dumps('projects/_/buckets/' + name + '/objects/' + obj), expr)
                if target == 'managed': self.assertIn(obj, text)
            for forbidden in ('startsWith', 'endsWith', '*', 'request.time', 'generation'):
                self.assertNotIn(forbidden, expr)
        self.assertEqual(len(m.TARGETS['managed'][1]), 7); self.assertEqual(m.TARGETS['upload'][0], review.SOURCE['bucket'])
        self.assertEqual(m.TARGETS['upload'][1], (review.SOURCE['object'],))

    def test_full_schema_etag_identity_and_existing_authority_fail_closed(self):
        good = policy('upload')
        bads = [[], {**good, 'etag': ''}, {**good, 'etag': None}, {**good, 'version': True},
                {**good, 'kind': 'other'}, {**good, 'resourceId': 'projects/_/buckets/wrong'},
                {**good, 'unknown': 'x'}, {**good, 'version': 1}]
        for key in ('kind', 'resourceId', 'etag', 'bindings'):
            p = copy.deepcopy(good); del p[key]; bads.append(p)
        for bad in bads:
            with self.assertRaises(ValueError): m.propose(bad, 'upload', base)
        for b in ({'role': 'roles/storage.objectAdmin', 'members': [m.MEMBER]}, m.binding('upload'),
                  {**m.binding('upload'), 'members': ['user:someone@example.invalid']}):
            p = copy.deepcopy(good); p['bindings'].append(b)
            with self.assertRaises(ValueError): m.propose(p, 'upload', base)

    def test_readback_rejects_every_unrelated_or_new_binding_change(self):
        expected = m.propose(policy('upload'), 'upload', base)
        bads = []
        for field, value in (('role', 'roles/storage.objectAdmin'), ('members', [m.MEMBER, 'allUsers']),
                             ('condition', {**expected['bindings'][-1]['condition'], 'expression': 'true'})):
            p = copy.deepcopy(expected); p['bindings'][-1][field] = value; bads.append(p)
        p = copy.deepcopy(expected); p['bindings'].pop(0); bads.append(p)
        p = copy.deepcopy(expected); p['bindings'][1]['condition']['expression'] = 'true'; bads.append(p)
        p = copy.deepcopy(expected); p['bindings'].append({'role': 'roles/storage.objectViewer', 'members': ['allUsers']}); bads.append(p)
        for bad in bads:
            with self.assertRaises(ValueError): m.same_policy(bad, expected, 'upload', base)
        reordered = copy.deepcopy(expected); reordered['bindings'].reverse(); reordered['etag'] = 'CHANGED'
        m.same_policy(reordered, expected, 'upload', base)

    def test_legacy_policy_upgrade_and_audits_are_preserved(self):
        p = policy('upload'); p['bindings'] = p['bindings'][:1]; p.pop('version')
        p['auditConfigs'] = [{'service': 'allServices', 'auditLogConfigs': [{'logType': 'DATA_READ'}]}]
        after = m.propose(p, 'upload', base)
        self.assertEqual(after['version'], 3); self.assertEqual(after['auditConfigs'], p['auditConfigs'])
        p2 = copy.deepcopy(after); p2.pop('auditConfigs')
        with self.assertRaises(ValueError): m.same_policy(p2, after, 'upload', base)

    def test_identity_ubla_keys_context_and_source_drift_prevent_any_put(self):
        mutations = [(4, {**SA, k: 'wrong'}) for k in SA]
        mutations += [(5, [{'name': 'unexpected-key'}]), (6, {**bucket('upload'), 'projectNumber': 353920863212}),
                      (7, {**bucket('managed'), 'iamConfiguration': {'uniformBucketLevelAccess': {'enabled': False}}}),
                      (8, {**OBJECT, 'generation': '999'}), (9, b'short\n'),
                      (2, {'auth': {'impersonate_service_account': 'wrong'}}), (2, {'storage': {'extra': 'wrong'}})]
        for index, value in mutations:
            code, _, calls, requests, files = self.run_fake(replace_cli={index: value})
            self.assertEqual(code, 1); self.assertEqual(len(calls), index); self.assertEqual(requests, [])
        for target in m.TARGETS:
            for field in ('name', 'projectNumber', 'location', 'metageneration', 'iamConfiguration'):
                with self.assertRaises(ValueError): m.bucket_record({**bucket(target), field: None}, target)

    def test_claim_evidence_and_saved_candidate_failure_stop_without_retry(self):
        for name in ('attempt.claim', 'upload-before.json', 'upload-proposed.json', 'managed-before.json',
                     'managed-proposed.json', 'upload-response.json', 'upload-after.json',
                     'managed-response.json', 'managed-after.json', 'receipt.json'):
            code, out, calls, requests, files = self.run_fake(save_fault=name)
            self.assertEqual(code, 1); self.assertNotIn('P8_SOURCE_READ_COMPLETE', out)
            self.assertNotIn(name, files)
            if name == 'attempt.claim': self.assertEqual(calls, []); self.assertEqual(requests, [])
        code, out, _, requests, _ = self.run_fake(file_fault=True)
        self.assertEqual(code, 1); self.assertEqual([r[4] for r in requests], ['GET', 'GET'])
        self.assertIn('STOP|FILE_UPLOAD', out)

    def test_provenance_and_one_shot_no_cleanup_boundary(self):
        for filename, size, digest in ((m.REVIEW.name, m.REVIEW_SIZE, m.REVIEW_SHA), (m.BASE.name, m.BASE_SIZE, m.BASE_SHA)):
            raw = (ROOT / 'tools' / filename).read_bytes()
            self.assertEqual(len(raw), size); self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
        raw = (ROOT / 'tools' / m.FILE).read_text()
        self.assertIn('os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600', raw)
        for forbidden in ('base.main(', 'review.main(', 'upload.main(', 'base.load_dependencies(', 'unlink(', 'rmtree(', 'subprocess', 'requests.'):
            self.assertNotIn(forbidden, raw)
        self.assertIn("{p.name for p in ROOT.iterdir()} == {FILE}", (ROOT / 'tools' / m.REVIEW.name).read_text())
        self.assertNotIn('print-access-token', json.dumps(m.binding('managed')))


if __name__ == '__main__': unittest.main()
