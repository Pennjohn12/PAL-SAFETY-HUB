"""Actual snapshot collector + original protected projection, entirely fake IO."""
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT/path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


m = load('preservation', 'tools/package8-protected-preservation-readback.py')
fixtures = load('corrected_fixtures', 'tests/package8-corrected-update-integration.test.py')


class PreservationTests(unittest.TestCase):
    def setUp(self):
        fixtures.IntegrationTests.setUp(self)
        self.preflight = {'before': self.c['request']['before'], 'body': self.c['request']['body'],
                          'mask': self.c['request']['mask'], 'protected': self.flow.protected(self.snap)}

    def post(self):
        snap = copy.deepcopy(self.snap)
        snap['FUNCTIONS_INVENTORY'][0] = copy.deepcopy(self.c['after'])
        snap['RUN_CENTRAL'].append({'metadata': {'name': self.flow.plan.FIRST.lower()}, 'spec': {}, 'status': {}})
        return snap

    def actual(self, *, mutate=None, claim_failure=False, http_status=200,
               command_failure=False, evidence_failure=False, escape=None,
               fail_command_at=None, malformed_source=False, malformed_http=False):
        base = load('adapter', 'tools/package8-corrected-update-run.py').adapter()
        h = load('harness', 'tests/package8-sdk14-first-update-run.test.py')
        transport = h.FakeTransport(self.c, self.snap); transport.updated = True
        if mutate: mutate(transport.snap)
        captured, requests, opens = [], [], []
        class Sink:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def write(self, raw): captured.append(raw); return len(raw)
            def flush(self): pass
            def fileno(self): return 1
        class Connection:
            def __init__(self, host, **kwargs): self.host = host
            def request(self, method, path, body, headers):
                requests.append((method, self.host, path))
                _, self.raw = transport.http_once(self.host, path, body, headers, method)
            def getresponse(self): self.status = http_status; return self
            def read(self, cap): return b'SENSITIVE invalid json' if malformed_http else self.raw
            def close(self): pass
        def open_file(path, flags, mode):
            opens.append((path, flags, mode))
            if (claim_failure and path.name.endswith('attempt.claim')) or (
                evidence_failure and path.name.endswith('result.json')): raise FileExistsError('SENSITIVE')
            return 1
        original = transport.command
        command_calls = 0
        def command(args, cap):
            nonlocal command_calls
            command_calls += 1
            if command_failure or command_calls == fail_command_at: raise RuntimeError('SENSITIVE token@example.invalid')
            raw = original(args, cap)
            return b'SENSITIVE invalid json' if malformed_source and command_calls == 19 else raw
        transport.command = command
        original_snapshot = base.CloudIO.snapshot
        def snapshot(cloud):
            if escape == 'command': cloud.command(['projects', 'add-iam-policy-binding', base.PROJECT])
            if escape == 'http': cloud.api('run.googleapis.com',
                '/v2/projects/'+base.PROJECT+'/locations/us-central1/services/'+self.flow.plan.FIRST.lower())
            return original_snapshot(cloud)
        reader = type('Reader', (), {'read_private': staticmethod(lambda _: json.dumps(self.preflight).encode())})
        output = io.StringIO()
        with patch.object(h, 'r', base), patch.object(h, 'flow', self.flow), patch.object(h.f, 'm', self.flow), \
             patch.object(base, 'directory'), patch.object(base.CloudIO, 'snapshot', snapshot), \
             patch.object(m.os, 'open', side_effect=open_file), \
             patch.object(m.os, 'fdopen', return_value=Sink()), patch.object(m.os, 'fsync'), \
             patch.object(m.os, 'O_NOFOLLOW', 0, create=True), \
             patch.object(m.http.client, 'HTTPSConnection', Connection), contextlib.redirect_stdout(output):
            code = m.execute(reader, base, self.flow, h.upload, transport, fixtures.PAYLOAD)
        self.assertIs(transport.command, command)
        self.assertNotIn('SENSITIVE', output.getvalue())
        self.assertNotIn('Bearer', b''.join(captured).decode())
        self.assertNotIn('X'*32, output.getvalue())
        self.assertTrue(all(method == 'GET' for method, _, _ in requests))
        return code, json.loads(output.getvalue().split('P8_PRESERVATION_RESULT|')[1]), transport.commands, requests, opens

    def test_actual_snapshot_success_exact_19_commands_two_gets(self):
        code, result, commands, requests, opens = self.actual()
        self.assertEqual(code, 0, result)
        self.assertEqual(result['status'], 'SELECTED_PRESERVATION_METADATA_ONLY')
        self.assertEqual((len(commands), len(requests)), (19, 2))
        self.assertEqual((result['cliCommands'], result['httpsGets']), (19, 2))
        for key in ('releaseReady','nextFunctionAuthorized','deploymentAuthorized','package8Complete',
                    'targetFreshlyReverified','independentImageAttestationVerified','buildPerformed','retryAllowed'):
            self.assertIs(result[key], False)
        self.assertEqual([p.name for p, _, _ in opens], [m.PREFIX+'attempt.claim', m.PREFIX+'result.json'])

    def test_six_sibling_drift_rejects(self):
        for sibling in range(1, 7):
            snap = self.post(); snap['FUNCTIONS_INVENTORY'][sibling]['labels']['drift'] = 'yes'
            with self.assertRaises(ValueError): m.compare(self.flow, self.preflight, snap)

    def test_nonp8_and_authority_source_drift_reject(self):
        mutations = (
            lambda s: s['runtimeKeys'].append({'name':'foreign'}),
            lambda s: s['runtimePolicy'].update(bindings=[{'role':'roles/owner','members':['allUsers']}]),
            lambda s: s['projectPolicy'].update(bindings=[{'role':'roles/owner','members':['allUsers']}]),
            lambda s: s['sourceMetadata'].update(size='999'),
            lambda s: s['repository'].update(cleanupPolicies={'unexpected':{}}),
            lambda s: s['RUN_EAST'].append({'metadata':{'name':'foreign'},'spec':{},'status':{}}),
        )
        for index, mutation in enumerate(mutations):
            with self.subTest(mutation=index):
                snap = self.post(); mutation(snap)
                with self.assertRaises(ValueError): m.compare(self.flow, self.preflight, snap)

    def test_baseline_missing_extra_malformed_or_changed_denies(self):
        for mutation in (lambda b: b.pop('runtime'), lambda b: b.update(extra='a'*64),
                         lambda b: b.update(runtime='bad'), lambda b: b.update(uploadBucket='a'*64)):
            before = copy.deepcopy(self.preflight); mutation(before['protected'])
            with self.assertRaises(ValueError): m.compare(self.flow, before, self.post())

    def test_expected_first_service_required_other_service_not_excluded(self):
        with self.assertRaises(ValueError): m.compare(self.flow, self.preflight, self.snap)
        snap = self.post(); snap['RUN_CENTRAL'].append({'metadata':{'name':self.flow.context.NAMES[1].lower()},'spec':{},'status':{}})
        with self.assertRaises(ValueError): m.compare(self.flow, self.preflight, snap)

    def test_consumed_claim_prevents_credentials_and_all_reads(self):
        code, result, commands, requests, _ = self.actual(claim_failure=True)
        self.assertEqual(code, 1); self.assertEqual(result['stage'], 'CLAIM')
        self.assertEqual((commands, requests), ([], []))

    def test_request_drift_prevents_even_claim(self):
        self.preflight['mask'] = 'foreign'
        code, result, commands, requests, opens = self.actual()
        self.assertEqual(code, 1); self.assertEqual(result['stage'], 'SAVED_PREFLIGHT')
        self.assertEqual((commands, requests), ([], []))
        self.assertEqual([p.name for p, _, _ in opens], [m.PREFIX+'result.json'])

    def test_transport_failures_fixed_no_retry(self):
        code, result, commands, requests, _ = self.actual(http_status=403)
        self.assertEqual(code, 1); self.assertEqual(result['reason'], 'PRESERVATION_CHECK_FAILED')
        self.assertEqual((len(commands), len(requests)), (17, 1))
        code, result, commands, requests, _ = self.actual(command_failure=True)
        self.assertEqual(code, 1); self.assertEqual((commands, requests), ([], []))

    def test_evidence_failure_overrides_pass(self):
        code, result, _, _, _ = self.actual(evidence_failure=True)
        self.assertEqual(code, 1); self.assertEqual(result['stage'], 'EVIDENCE')

    def test_command_and_https_scope_escape_rejected_before_transport(self):
        for escape in ('command', 'http'):
            code, result, commands, requests, _ = self.actual(escape=escape)
            self.assertEqual(code, 1)
            self.assertEqual(result['stage'], 'SNAPSHOT')
            self.assertEqual((len(commands), requests), (4, []))

    def test_repository_activity_changes_do_not_masquerade_as_authority_drift(self):
        snap = self.post(); snap['repository'].update(sizeBytes='99999', updateTime='2026-10-21T15:00:00Z')
        self.assertTrue(m.compare(self.flow, self.preflight, snap)['selectedBuildAuthorityUnchanged'])

    def test_target_observed_failed_or_enabled_denies_without_claiming_full_reverification(self):
        for mutate in (lambda f: f.update(state='FAILED'),
                       lambda f: f['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled')):
            snap = self.post(); mutate(snap['FUNCTIONS_INVENTORY'][0])
            with self.assertRaises(ValueError): m.compare(self.flow, self.preflight, snap)

    def test_bootstrap_wrong_argument_stops_without_loading(self):
        with patch.object(m, 'execute') as execute, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(m.main(['--update']), 1)
        execute.assert_not_called()

    def test_final_source_command_failure_and_json_failure_have_distinct_fixed_attribution(self):
        for kwargs, processing in (({'fail_command_at':19}, 'CLI_COMMAND'),
                                   ({'malformed_source':True}, 'CLI_JSON')):
            code, result, _, requests, _ = self.actual(**kwargs)
            self.assertEqual(code, 1)
            self.assertEqual((result['stage'], result['observation'], result['processing']),
                             ('SNAPSHOT','sourceMetadata',processing))
            self.assertEqual((result['cliCommands'], result['httpsGets'], len(requests)), (19,2,2))

    def test_https_status_and_json_failure_have_distinct_fixed_attribution(self):
        for kwargs, processing in (({'http_status':403}, 'HTTPS_STATUS'),
                                   ({'malformed_http':True}, 'HTTPS_JSON')):
            code, result, _, requests, _ = self.actual(**kwargs)
            self.assertEqual(code, 1)
            self.assertEqual((result['observation'], result['processing']), ('UPLOAD_IAM',processing))
            self.assertEqual(len(requests), 1)

    def test_every_command_failure_is_attributed_without_raw_output(self):
        for index in range(1,20):
            with self.subTest(command=index):
                code, result, commands, _, _ = self.actual(fail_command_at=index)
                self.assertEqual(code, 1)
                self.assertEqual(result['cliCommands'], index)
                self.assertEqual(result['processing'], 'CLI_COMMAND')
                self.assertEqual(len(commands), index-1)
                self.assertIn(result['observation'], m.OBSERVATIONS)

    def test_arbitrary_attribution_inputs_collapse_to_fixed_labels(self):
        for value in ('SENSITIVE uid@example.invalid /path token', {}, [], None, 123):
            self.assertEqual(m.attribution(value,value), {'observation':'LOCAL','processing':'PREFLIGHT'})


if __name__ == '__main__': unittest.main()
