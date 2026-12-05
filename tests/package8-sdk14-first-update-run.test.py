"""Actual adapter with fake bounded transport: no commands, files or network run."""
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


r = load('adapter', 'tools/package8-sdk14-first-update-run.py')
f = load('flowtests', 'tests/package8-sdk14-first-update-flow.test.py')
flow = f.m
upload = load('upload_parser', 'tools/package8-sdk14-source-upload.py')


class FakeTransport:
    def __init__(self, c, snap):
        self.c, self.snap = copy.deepcopy(c), copy.deepcopy(snap)
        self.commands, self.requests = [], []
        self.updated = False
        self.fail_patch = False

    def command(self, args, cap):
        self.commands.append(args)
        assert args[0] == r.GCLOUD
        assert '--project=' + r.PROJECT in args
        if args[1:3] == ['auth', 'list']: return (r.ACCOUNT + '\n').encode()
        if args[1:3] == ['auth', 'print-access-token']: return b'X' * 32 + b'\n'
        assert '--account=' + r.ACCOUNT in args
        words = args[1:]
        if words[:2] == ['config', 'list']:
            value = {'core': {'project': r.PROJECT, 'account': r.ACCOUNT}}
        elif words[:2] == ['projects', 'describe']:
            value = {'projectId': r.PROJECT, 'projectNumber': flow.plan.NUMBER, 'lifecycleState': 'ACTIVE'}
        elif words[:2] == ['projects', 'get-iam-policy']: value = self.snap['projectPolicy']
        elif words[:3] == ['artifacts', 'repositories', 'get-iam-policy']: value = self.snap['repositoryPolicy']
        elif words[:3] == ['artifacts', 'repositories', 'describe']: value = self.snap['repository']
        elif words[:2] == ['iam', 'service-accounts']:
            kind = 'builder' if any(flow.grants.BUILDER in x for x in words) else 'runtime'
            if words[2] == 'describe': value = self.snap[kind]
            elif words[2:4] == ['keys', 'list']: value = self.snap[kind + 'Keys']
            elif words[2] == 'get-iam-policy': value = self.snap[kind + 'Policy']
            else: raise AssertionError('unexpected IAM command')
        elif words[:3] == ['storage', 'buckets', 'describe']:
            kind = 'upload' if words[3] == 'gs://' + flow.plan.SOURCE['bucket'] else 'managed'
            assert words[3] == 'gs://' + flow.grants.TARGETS[kind][0]
            value = self.snap[kind + 'Bucket']
        elif words[:3] == ['storage', 'objects', 'describe']:
            value = self.snap['sourceMetadata']
        elif words[:2] == ['functions', 'list']:
            value = copy.deepcopy(self.snap['FUNCTIONS_INVENTORY'])
            if self.updated: value[0] = copy.deepcopy(self.c['after'])
        elif words[:3] == ['run', 'services', 'list']:
            central = '--region=us-central1' in words
            value = copy.deepcopy(self.snap['RUN_CENTRAL' if central else 'RUN_EAST'])
            if central and self.updated: value.append({'metadata': {'name': flow.plan.FIRST.lower()}, 'spec': {}, 'status': {}})
        else: raise AssertionError('unexpected command')
        return json.dumps(value).encode()

    def http_once(self, host, path, body, headers, method):
        self.requests.append((host, path, body, method))
        assert headers == {'Authorization': 'Bearer ' + 'X' * 32, 'Content-Type': 'application/json'}
        if method == 'PATCH':
            assert host == 'cloudfunctions.googleapis.com'
            assert path.startswith('/v2/' + flow.plan.FUNCTION + '?updateMask=')
            assert json.loads(body) == self.c['request']['body']
            if self.fail_patch: raise TimeoutError('ambiguous sensitive transport message')
            self.updated = True
            value = f.op()
        elif host == 'cloudfunctions.googleapis.com':
            assert method == 'GET'
            if path == '/v2/' + flow.plan.FUNCTION:
                value = self.c['after'] if self.updated else self.c['request']['before']
            else:
                assert path == '/v2/' + flow.OP_PREFIX + 'synthetic'; value = f.op(True)
        elif host == 'run.googleapis.com':
            service = '/v2/' + self.c['run']['name']
            if path == service: value = self.c['run']
            elif path == service + ':getIamPolicy?options.requestedPolicyVersion=3': value = self.c['policy']
            else:
                assert path == '/v2/' + self.c['revision']['name']; value = self.c['revision']
        elif host == 'cloudbuild.googleapis.com':
            assert path == '/v1/' + self.c['build']['name']; value = self.c['build']
        elif host == 'storage.googleapis.com':
            if '/iam?' in path:
                kind = 'upload' if flow.plan.SOURCE['bucket'] in path else 'managed'
                assert path == '/storage/v1/b/' + flow.grants.TARGETS[kind][0] + '/iam?optionsRequestedPolicyVersion=3'
                value = self.snap[kind + 'Policy']
            else:
                assert 'alt=media' not in path and 'generation=' in path and 'fields=' in path
                assert '/o/createEmployeeLinkPendingV1%2Ffunction-source.zip?' in path
                value = self.c['managed_metadata']
        else: raise AssertionError('unexpected HTTP host')
        assert method == 'PATCH' or body is None
        return {}, json.dumps(value).encode()


class AdapterTests(unittest.TestCase):
    # Reuse only setup for synthetic baseline pins, not its test suite.
    def setUp(self):
        f.FlowTests.setUp(self)
        self.transport = FakeTransport(self.c, self.snap)
        self.http_patch = patch.object(upload, 'http_once', self.transport.http_once)
        self.http_patch.start(); self.addCleanup(self.http_patch.stop)
        p = patch.object(r, 'read_pinned', return_value=f.fixtures.ZIP)
        p.start(); self.addCleanup(p.stop)

    def actual(self):
        io = r.CloudIO(flow, upload, self.transport)
        records = {}
        def save(name, value):
            if name in records: raise FileExistsError('exclusive')
            records[name] = copy.deepcopy(value)
        io.save = save
        io.sleep = lambda _: None
        io.utc = lambda: self.c['completed'] if self.transport.updated else self.c['started']
        return io, records

    def test_actual_closed_queries_and_http_sequence(self):
        io, records = self.actual()
        result = flow.Once().run(io, f.fixtures.ZIP)
        self.assertEqual(result['status'], 'FLOW_CHECKS_PASS', result)
        self.assertEqual(io.cli, 34)
        self.assertEqual(io.http, 14)
        self.assertEqual(io.patch_attempts, 1)
        self.assertEqual([q[3] for q in self.transport.requests].count('PATCH'), 1)
        self.assertTrue(all(q[3] in ('GET', 'PATCH') for q in self.transport.requests))
        self.assertNotIn('Bearer', json.dumps(records))
        self.assertFalse(result['liveEvidenceVerified'])

    def test_actual_patch_timeout_is_not_retried_or_followed_by_reads(self):
        io, records = self.actual(); self.transport.fail_patch = True
        result = flow.Once().run(io, f.fixtures.ZIP)
        self.assertEqual(result['status'], 'STOP'); self.assertEqual(result['patchAttempts'], 1)
        self.assertEqual(io.patch_attempts, 1)
        self.assertEqual(self.transport.requests[-1][3], 'PATCH')
        self.assertNotIn('sensitive', json.dumps(records))

    def test_derived_resource_rejection_happens_before_http(self):
        io, _ = self.actual(); io.claimed = True; io.token = 'X' * 32
        self.transport.updated = True
        self.transport.c['after']['buildConfig']['build'] = 'projects/other/locations/us-central1/builds/foreign'
        with self.assertRaises(ValueError): io.collect()
        self.assertFalse(any(q[0] == 'cloudbuild.googleapis.com' for q in self.transport.requests))

    def test_http_boundary_rejects_extra_authority_paths_and_second_patch(self):
        io, _ = self.actual(); io.claimed = True; io.token = 'X' * 32
        for host, path, method in (
            ('storage.googleapis.com', '/storage/v1/b/other/o/secret?alt=media', 'GET'),
            ('cloudfunctions.googleapis.com', '/v2/projects/other/locations/us-central1/functions/name', 'GET'),
            ('run.googleapis.com', '/v2/projects/other/locations/us-central1/services/name', 'GET'),
            ('cloudbuild.googleapis.com', '/v1/projects/other/locations/us-central1/builds/name', 'GET'),
            ('storage.googleapis.com', '/storage/v1/b/other/iam', 'PATCH')):
            with self.assertRaises(ValueError): io.api(host, path, b'{}' if method == 'PATCH' else None, method)
        self.assertEqual(self.transport.requests, [])
        io.before = copy.deepcopy(self.c['request']['before'])
        io.patch(self.c['request']['body'], self.c['request']['mask'])
        with self.assertRaises(ValueError): io.patch(self.c['request']['body'], self.c['request']['mask'])
        self.assertEqual(len(self.transport.requests), 1)

    def test_wrong_account_or_credential_override_stops_before_token_and_http(self):
        original = self.transport.command
        for malformed in ('account', 'override'):
            with self.subTest(malformed=malformed):
                io, _ = self.actual()
                self.transport.commands = []; self.transport.requests = []
                def fake(args, cap):
                    value = original(args, cap)
                    if args[1:3] == ['auth', 'list'] and malformed == 'account': return b'other@example.invalid\n'
                    if args[1:3] == ['config', 'list'] and malformed == 'override':
                        config = json.loads(value); config['auth'] = {'impersonate_service_account': 'other'}
                        return json.dumps(config).encode()
                    return value
                self.transport.command = fake
                result = flow.Once().run(io, f.fixtures.ZIP)
                self.assertEqual(result['phase'], 'CLAIM')
                self.assertEqual(self.transport.requests, [])
                self.assertFalse(any('print-access-token' in q for q in self.transport.commands))
                self.assertIn(io.observation, r.OBSERVATIONS)


class CapsulePins(unittest.TestCase):
    def test_all_existing_source_pins_and_new_flow_match(self):
        for name, (size, sha) in r.PINS.items():
            path = ROOT / ('output/package8-sdk14-upload-a42fda1/source.zip' if name == 'source.zip' else name)
            raw = path.read_bytes()
            self.assertEqual(len(raw), size, name)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), sha, name)

    def test_no_cleanup_historical_main_or_permission_writer(self):
        source = (ROOT / 'tools/package8-sdk14-first-update-run.py').read_text()
        tree = ast.parse(source)
        calls = {n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        self.assertFalse(calls & {'unlink', 'rmdir', 'remove', 'rmtree', 'load_dependencies', 'propose'})
        for forbidden in ('set-iam-policy', 'add-iam-policy-binding', 'generateUploadUrl', 'alt=media'):
            self.assertNotIn(forbidden, source)
        constants = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and type(n.value) is str}
        self.assertFalse(constants & {'DELETE', 'PUT', 'POST'})
        self.assertIn('os.O_EXCL | os.O_NOFOLLOW', source)
        self.assertIn("io.token = None", source)


if __name__ == '__main__': unittest.main()
