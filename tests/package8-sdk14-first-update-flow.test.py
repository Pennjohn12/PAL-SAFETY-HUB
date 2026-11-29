"""Offline sequencing tests. Synthetic metadata and clocks are NOT live proof."""
import ast
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load('flow', 'tools/package8-sdk14-first-update-flow.py')
fixtures = load('flow_fixture', 'tests/package8-sdk14-first-update-plan.test.py')


def snapshot(c):
    before = copy.deepcopy(c['request']['before'])
    functions = [dict(before, name=f'projects/{m.plan.PROJECT}/locations/us-central1/functions/{name}')
                 for name in m.context.NAMES]
    functions += [{'name': f'projects/{m.plan.PROJECT}/locations/us-central1/functions/protected{i}',
                   'state': 'ACTIVE'} for i in range(22)]
    empty = {'etag': 'synthetic', 'bindings': []}
    result = {
        'FUNCTIONS_INVENTORY': functions,
        'RUN_CENTRAL': [{'metadata': {'name': f'protected{i}'}, 'spec': {}, 'status': {}} for i in range(21)],
        'RUN_EAST': [{'metadata': {'name': f'east{i}'}, 'spec': {}, 'status': {}} for i in range(2)],
        'projectPolicy': copy.deepcopy(empty), 'repositoryPolicy': copy.deepcopy(empty),
        'builderPolicy': copy.deepcopy(empty), 'runtimePolicy': copy.deepcopy(empty),
        'builderKeys': [], 'runtimeKeys': [],
        'builder': {'name': f'projects/{m.plan.PROJECT}/serviceAccounts/{m.grants.BUILDER}',
                    'projectId': m.plan.PROJECT, 'email': m.grants.BUILDER,
                    'uniqueId': m.grants.UID, 'disabled': False},
        'runtime': {'name': f'projects/{m.plan.PROJECT}/serviceAccounts/{m.context.RUNTIME}',
                    'projectId': m.plan.PROJECT, 'email': m.context.RUNTIME,
                    'uniqueId': '123456789', 'disabled': False},
        'repository': {'name': m.plan.init.contract.REPOSITORY, 'format': 'DOCKER', 'mode': 'STANDARD_REPOSITORY'},
        'sourceMetadata': {'bucket': m.plan.SOURCE['bucket'], 'name': m.plan.SOURCE['object'],
                           'generation': m.plan.SOURCE['generation'], 'metageneration': '1',
                           'size': str(m.plan.ZIP_SIZE), 'md5Hash': m.plan.ZIP_MD5, 'contentType': 'application/zip'},
    }
    for target in ('upload', 'managed'):
        bucket = m.grants.TARGETS[target][0]
        result[target + 'Policy'] = {'kind': 'storage#policy', 'resourceId': 'projects/_/buckets/' + bucket,
                                    'version': 3, 'etag': 'synthetic', 'bindings': [m.grants.binding(target)]}
        result[target + 'Bucket'] = {'name': bucket, 'projectNumber': m.plan.NUMBER,
                                    'location': 'US-CENTRAL1', 'metageneration': '1',
                                    'iamConfiguration': {'uniformBucketLevelAccess': {'enabled': True}}}
    return result


def op(done=False):
    value = {'name': m.OP_PREFIX + 'synthetic', 'done': done, 'metadata': {
        '@type': 'type.googleapis.com/google.cloud.functions.v2.OperationMetadata',
        'target': m.plan.FUNCTION, 'verb': 'update', 'apiVersion': 'v2'}}
    if done:
        value['response'] = {'@type': 'type.googleapis.com/google.cloud.functions.v2.Function', 'name': m.plan.FUNCTION}
    return value


class MemoryIO:
    def __init__(self, c, snap):
        self.c, self.snap = copy.deepcopy(c), copy.deepcopy(snap)
        self.records, self.events = {}, []
        self.fault = None
        self.clock, self.reads, self.snapshots = 0, 0, 0
        self.polls = [op(True)]
        self.patch_result = op()
        self.final_mutation = lambda s: None
        self.before_mutation = lambda b: None

    def hit(self, name):
        self.events.append(name)
        if name == self.fault:
            raise RuntimeError('sensitive email/token/path should never escape')

    def monotonic(self): return self.clock
    def utc(self): return self.c['started'] if 'patch' not in self.events else self.c['completed']
    def sleep(self, seconds):
        self.hit('sleep'); self.clock += seconds

    def save(self, name, value):
        self.hit('save:' + name)
        if name in self.records:
            raise FileExistsError('create-only')
        self.records[name] = copy.deepcopy(value)

    def claim(self, value): self.save('attempt.claim', value)

    def first_function(self):
        self.hit('first_function')
        value = copy.deepcopy(self.c['request']['before'])
        self.reads += 1
        if self.reads > 1: self.before_mutation(value)
        return value

    def snapshot(self):
        self.hit('snapshot')
        value = copy.deepcopy(self.snap)
        self.snapshots += 1
        if self.snapshots > 1:
            value['FUNCTIONS_INVENTORY'] = [copy.deepcopy(self.c['after']) if f['name'] == m.plan.FUNCTION else f
                                            for f in value['FUNCTIONS_INVENTORY']]
            value['RUN_CENTRAL'].append({'metadata': {'name': m.plan.FIRST.lower()}, 'spec': {}, 'status': {}})
            self.final_mutation(value)
        return value

    def patch(self, body, mask):
        self.hit('patch')
        assert body == self.c['request']['body'] and mask == self.c['request']['mask']
        return copy.deepcopy(self.patch_result)

    def poll(self, name):
        self.hit('poll')
        assert name == m.OP_PREFIX + 'synthetic'
        return copy.deepcopy(self.polls.pop(0) if self.polls else op())

    def collect(self):
        self.hit('collect')
        return {k: copy.deepcopy(self.c[k]) for k in ('after', 'run', 'policy', 'build', 'managed_metadata', 'revision')}


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.c = fixtures.case()
        self.snap = snapshot(self.c)
        # Exact synthetic baselines isolate validator behavior. Production pins
        # stay hard-coded and are separately checked against saved receipts.
        expected = {k: (m.context.normalize(k, self.snap[k])[2]['nonP8Count'],
                         m.context.normalize(k, self.snap[k])[2]['nonP8Sha256']) for k in m.BASELINES}
        pairs = [('POLICY_PINS', {k: m.plan.digest(self.snap[k]) for k in m.POLICY_PINS}),
                 ('BASELINES', expected),
                 ('BEFORE_PIN', m.plan.digest(m.context.function_record(self.c['request']['before'], m.plan.FIRST)[0])),
                 ('SIBLING_PINS', tuple(m.plan.digest(m.context.function_record(f, n)[0])
                    for f, n in zip(self.snap['FUNCTIONS_INVENTORY'][1:7], m.context.NAMES[1:], strict=True))),
                 ('RUNTIME_PIN', m.plan.digest(m.context.normalize('RUNTIME', self.snap['runtime'])[0]))]
        for key, value in pairs:
            p = patch.object(m, key, value); p.start(); self.addCleanup(p.stop)

    def io(self): return MemoryIO(self.c, self.snap)

    def test_complete_actual_validator_sequence_and_no_fabricated_live_credit(self):
        io = self.io()
        result = m.Once().run(io, fixtures.ZIP)
        self.assertEqual(result['status'], 'FLOW_CHECKS_PASS', result)
        self.assertEqual(io.events.count('patch'), 1)
        self.assertEqual(io.events.count('poll'), 1)
        self.assertEqual(io.snapshots, 2)
        self.assertLess(io.events.index('save:patch-attempt.json'), io.events.index('patch'))
        self.assertLess(io.events.index('save:attempt.claim'), io.events.index('snapshot'))
        self.assertLess(io.events.index('collect'), io.events.index('save:receipt.json'))
        for key in ('liveEvidenceVerified', 'releaseReady', 'nextFunctionAuthorized', 'deploymentAuthorized', 'retryAllowed'):
            self.assertIs(result[key], False)

    def test_stage_faults_never_resubmit_and_never_expose_error(self):
        before = ['save:attempt.claim', 'first_function', 'snapshot', 'save:preflight.json', 'save:patch-attempt.json']
        after = ['patch', 'save:operation-000.json', 'sleep', 'poll', 'save:operation-001.json', 'collect', 'save:receipt.json']
        for fault in before + after:
            with self.subTest(fault=fault):
                io = self.io(); io.fault = fault
                result = m.Once().run(io, fixtures.ZIP)
                self.assertEqual(result['status'], 'STOP')
                self.assertEqual(io.events.count('patch'), 0 if fault in before else 1)
                self.assertNotIn('sensitive', json.dumps(result))
                self.assertNotIn('token/path', json.dumps(io.records))

    def test_same_instance_and_durable_claim_block_second_run(self):
        io = self.io(); runner = m.Once()
        self.assertEqual(runner.run(io, fixtures.ZIP)['status'], 'FLOW_CHECKS_PASS')
        event_count = len(io.events)
        self.assertEqual(runner.run(io, fixtures.ZIP)['phase'], 'ALREADY_USED')
        self.assertEqual(len(io.events), event_count)
        self.assertEqual(m.Once().run(io, fixtures.ZIP)['phase'], 'CLAIM')
        self.assertEqual(io.events.count('patch'), 1)

    def test_target_and_request_bytes_are_checked_before_submission(self):
        io = self.io(); io.before_mutation = lambda b: b['labels'].update(drift='true')
        self.assertEqual(m.Once().run(io, fixtures.ZIP)['phase'], 'FINAL_TARGET')
        self.assertNotIn('patch', io.events)
        io = self.io()
        self.assertEqual(m.Once().run(io, fixtures.ZIP[:-1])['phase'], 'REQUEST')
        self.assertNotIn('patch', io.events)

    def test_failed_malformed_and_foreign_operations_stop_without_following(self):
        bad = []
        for key, value in [('name', m.OP_PREFIX.replace(m.plan.PROJECT, 'other') + 'synthetic'),
                           ('done', 1), ('response', {}), ('extra', 'unreviewed')]:
            v = op(); v[key] = value; bad.append(v)
        for key, value in [('target', m.plan.FUNCTION + 'other'), ('verb', 'create'),
                           ('apiVersion', 'v1'), ('cancelRequested', True), ('@type', 'other')]:
            v = op(); v['metadata'][key] = value; bad.append(v)
        for v in bad:
            io = self.io(); io.patch_result = v
            result = m.Once().run(io, fixtures.ZIP)
            self.assertEqual(result['status'], 'STOP'); self.assertNotIn('poll', io.events)
            self.assertEqual(result['patchAttempts'], 1)
        io = self.io(); v = op(True); del v['response']; v['error'] = {'code': 7, 'message': 'sensitive'}
        io.patch_result = v
        result = m.Once().run(io, fixtures.ZIP)
        self.assertEqual(result['phase'], 'OPERATION_RESULT'); self.assertNotIn('collect', io.events)
        self.assertEqual(io.records['operation-000.json']['errorCode'], 7)
        self.assertNotIn('sensitive', json.dumps(io.records))

    def test_operation_name_cannot_change_between_polls(self):
        io = self.io(); io.polls[0]['name'] += 'other'
        result = m.Once().run(io, fixtures.ZIP)
        self.assertEqual(result['phase'], 'POLL'); self.assertNotIn('collect', io.events)

    def test_poll_count_and_total_deadline_are_bounded_without_cancellation(self):
        io = self.io(); io.polls = []
        result = m.Once().run(io, fixtures.ZIP)
        self.assertEqual(result['status'], 'STOP'); self.assertEqual(result['polls'], m.MAX_POLLS)
        self.assertEqual(io.events.count('patch'), 1); self.assertTrue(result['cloudMayStillBeRunning'])
        io = self.io()
        io.sleep = lambda _: setattr(io, 'clock', m.TOTAL_SECONDS)
        result = m.Once().run(io, fixtures.ZIP)
        self.assertEqual(result['phase'], 'POLL'); self.assertNotIn('poll', io.events)

    def test_source_iam_identity_and_inventory_mutations_block_preflight(self):
        mutations = [lambda s: s['sourceMetadata'].update(generation='1'),
                     lambda s: s['builder'].update(uniqueId='1'),
                     lambda s: s['runtime'].update(disabled=True),
                     lambda s: s['builderKeys'].append({}), lambda s: s['runtimeKeys'].append({}),
                     lambda s: s['repository'].update(kmsKeyName='other'),
                     lambda s: s['uploadBucket']['iamConfiguration']['uniformBucketLevelAccess'].update(enabled=False),
                     lambda s: s['managedPolicy']['bindings'][0]['members'].append('allUsers'),
                     lambda s: s['projectPolicy'].update(etag='drift'),
                     lambda s: s['RUN_EAST'].pop(),
                     lambda s: s['FUNCTIONS_INVENTORY'][1].update(state='ACTIVE'),
                     lambda s: s['FUNCTIONS_INVENTORY'].append(copy.deepcopy(s['FUNCTIONS_INVENTORY'][0])),
                     lambda s: s.update(unexpected={})]
        for mutation in mutations:
            io = self.io(); mutation(io.snap)
            result = m.Once().run(io, fixtures.ZIP)
            self.assertEqual(result['phase'], 'PREFLIGHT'); self.assertNotIn('patch', io.events)

    def test_other_six_functions_and_protected_iam_cannot_change_at_postcheck(self):
        mutations = [lambda s: s['FUNCTIONS_INVENTORY'][1].update(state='ACTIVE'),
                     lambda s: s['FUNCTIONS_INVENTORY'][0].update(state='FAILED'),
                     lambda s: s['RUN_CENTRAL'].pop(),
                     lambda s: s['RUN_EAST'][0]['spec'].update(drift=True),
                     lambda s: s['builderPolicy'].update(etag='changed'),
                     lambda s: s['sourceMetadata'].update(metageneration='2')]
        for mutation in mutations:
            io = self.io(); io.final_mutation = mutation
            result = m.Once().run(io, fixtures.ZIP)
            self.assertEqual(result['phase'], 'PRESERVATION'); self.assertNotIn('receipt.json', io.records)
            self.assertEqual(io.events.count('patch'), 1)

    def test_operation_success_alone_does_not_credit_build_or_private_transport(self):
        for mutation in (lambda c: c['build'].update(status='FAILURE'),
                         lambda c: c['policy'].update(bindings=[{'role': 'roles/run.invoker', 'members': ['allUsers']}])):
            io = self.io(); mutation(io.c)
            result = m.Once().run(io, fixtures.ZIP)
            self.assertEqual(result['phase'], 'VERIFY_BUILD'); self.assertNotIn('receipt.json', io.records)
        io = self.io(); io.polls[0]['metadata']['buildName'] = f'projects/{m.plan.PROJECT}/locations/us-central1/builds/other'
        self.assertEqual(m.Once().run(io, fixtures.ZIP)['phase'], 'VERIFY_BUILD')

    def test_failure_evidence_failure_is_not_success_or_retry(self):
        io = self.io(); io.records['failure.json'] = {}; io.fault = 'patch'
        result = m.Once().run(io, fixtures.ZIP)
        self.assertFalse(result['failureEvidenceSaved']); self.assertEqual(result['patchAttempts'], 1)

    def test_no_live_adapter_or_deletion_network_credentials_in_module(self):
        raw = (ROOT / 'tools/package8-sdk14-first-update-flow.py').read_text()
        tree = ast.parse(raw)
        imported = {n.names[0].name for n in ast.walk(tree) if isinstance(n, ast.Import)}
        self.assertTrue(imported <= {'copy', 'hashlib', 're', 'types'})
        self.assertNotIn('__main__', raw)
        calls = {n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        self.assertFalse(calls & {'unlink', 'rmdir', 'request', 'Popen', 'execv'})


class ProductionPins(unittest.TestCase):
    def test_policy_pins_match_preserved_receipts(self):
        base = json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_BUILDER_BASE_ACCESS_PASS_2026_10_18.json').read_text())['record']
        grant = json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_SOURCE_READ_GRANTS_PASS_2026_10_19.json').read_text())['record']
        self.assertEqual(m.POLICY_PINS['projectPolicy'], base['projectPolicySha256'])
        self.assertEqual(m.POLICY_PINS['repositoryPolicy'], base['repositoryPolicySha256'])
        self.assertEqual(m.POLICY_PINS['uploadPolicy'], grant['policySha256']['upload'])
        self.assertEqual(m.POLICY_PINS['managedPolicy'], grant['policySha256']['managed'])


if __name__ == '__main__': unittest.main()
