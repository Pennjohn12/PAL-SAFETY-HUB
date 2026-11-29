"""Offline first-update tests. API-shaped fixtures are NOT live evidence."""
import ast
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load('first_update', 'tools/package8-sdk14-first-update-plan.py')
fixtures = load('initialization_fixture', 'tests/package8-sdk14-runtime-initialization.test.py')
ZIP = (ROOT / 'output/package8-sdk14-upload-a42fda1/source.zip').read_bytes()


def case(managed=True):
    old_request, old = fixtures.case(m.FIRST)
    c = json.loads(json.dumps(old).replace('2026-09-12', '2026-10-19'))
    request = m.make_request(old_request['before'], ZIP)
    c.pop('approved_transport')
    c['request'] = request
    c['after']['labels'] = copy.deepcopy(request['body']['labels'])
    desired = copy.deepcopy(request['body']['serviceConfig'])
    c['after']['serviceConfig'].update(desired)
    c['run']['template']['containers'][0]['env'] = [
        {'name': k, 'value': v} for k, v in desired['environmentVariables'].items()]
    run = c['run']
    revision_name = run['name'] + '/revisions/' + m.FIRST.lower() + '-00001-abc'
    run['latestReadyRevision'] = revision_name
    run['latestCreatedRevision'] = revision_name
    run['trafficStatuses'][0]['revision'] = revision_name
    c['after']['serviceConfig']['revision'] = revision_name.rsplit('/', 1)[1]
    resolved = ({'bucket': m.MANAGED_BUCKET, 'object': m.MANAGED_OBJECT, 'generation': '1792400000000001'}
                if managed else copy.deepcopy(m.SOURCE))
    cfg = c['after']['buildConfig']
    cfg['source'] = {'storageSource': copy.deepcopy(resolved)}
    cfg['sourceProvenance'] = {'resolvedStorageSource': copy.deepcopy(resolved)}
    image = m.IMAGE_PREFIX + m.FIRST.lower()
    immutable = image + '@sha256:' + 'a' * 64
    run['template']['containers'][0]['image'] = image + ':version_1'
    c['build'] = {'name': cfg['build'], 'id': cfg['build'].rsplit('/', 1)[1], 'projectId': m.PROJECT,
        'status': 'SUCCESS', 'serviceAccount': m.init.contract.WORKER,
        'createTime': '2026-10-19T12:00:01Z', 'startTime': '2026-10-19T12:01:00Z',
        'finishTime': '2026-10-19T12:02:00Z', 'source': {'storageSource': copy.deepcopy(resolved)},
        'sourceProvenance': {'resolvedStorageSource': copy.deepcopy(resolved)},
        'results': {'images': [{'name': image + ':version_1', 'digest': 'sha256:' + 'a' * 64}]}}
    c['managed_metadata'] = ({'bucket': resolved['bucket'], 'name': resolved['object'],
        'generation': resolved['generation'], 'size': str(m.ZIP_SIZE), 'md5Hash': m.ZIP_MD5,
        'contentType': 'application/zip', 'timeCreated': '2026-10-19T12:00:02Z'} if managed else None)
    c['revision'] = {**copy.deepcopy(run['template']), 'name': revision_name, 'service': run['name'],
                     'createTime': '2026-10-19T12:02:01Z', 'reconciling': False,
                     'generation': '1', 'observedGeneration': '1',
                     'conditions': [{'type': 'Ready', 'state': 'CONDITION_SUCCEEDED'}]}
    c['revision']['containers'][0]['image'] = immutable
    return c


class FirstUpdateTests(unittest.TestCase):
    def test_exact_uploaded_bytes_fixed_request_and_project_only_configuration(self):
        c = case(); request = c['request']
        self.assertEqual(request['body']['name'], m.FUNCTION)
        self.assertEqual(request['expected_source'], m.SOURCE)
        self.assertEqual(json.loads(m.CONFIG), {'projectId': m.PROJECT})
        self.assertEqual(request['mask'], ','.join(m.init.MASK))
        self.assertFalse(m.verify_fresh_before(request, request['before'])['apiCompareAndSwap'])
        for payload in (b'', ZIP[:-1], ZIP + b'0'):
            with self.assertRaisesRegex(ValueError, 'EXACT_UPLOADED_ZIP'):
                m.make_request(request['before'], payload)
        for name in m.init.contract.NAMES[1:]:
            before = copy.deepcopy(request['before']); before['name'] = m.FUNCTION.replace(m.FIRST, name)
            with self.assertRaisesRegex(ValueError, 'FIRST_FUNCTION_ONLY'): m.make_request(before, ZIP)

    def test_prior_and_request_drift_never_silently_rebased(self):
        for mutation in (lambda r: r['before'].update(updateTime='2026-10-19T11:59:00Z'),
                         lambda r: r['before']['labels'].update(extra='changed'),
                         lambda r: r['body']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
                         lambda r: r.update(expected_source={**m.SOURCE, 'generation': '1'}),
                         lambda r: r.update(mask='*')):
            c = case(); request = c['request']; original = copy.deepcopy(request['before']); mutation(request)
            with self.assertRaises(ValueError): m.verify_fresh_before(request, original)

    def test_managed_and_direct_source_complete_with_accurate_limits_and_no_mutation(self):
        for managed in (False, True):
            c = case(managed); original = copy.deepcopy(c)
            result = m.verify_complete(**c)
            self.assertEqual(c, original)
            self.assertEqual(result['status'], 'LOCAL_FIRST_UPDATE_EVIDENCE_MATCH')
            for key in ('liveEvidenceVerified', 'signedAttestationVerified', 'releaseReady',
                        'effectiveIamConfinementVerified', 'deploymentAuthorized', 'nextFunctionAuthorized',
                        'downloadedSourceSha256Verified'):
                self.assertIs(result[key], False)

    def test_wrong_source_generation_union_name_copy_time_and_checksum(self):
        mutations = [lambda c: c['build']['source']['storageSource'].update(generation='1'),
                     lambda c: c['build']['source'].update(repoSource={}),
                     lambda c: c['after']['buildConfig']['sourceProvenance']['resolvedStorageSource'].update(generation='1'),
                     lambda c: c['after']['buildConfig']['source']['storageSource'].update(generation='1'),
                     lambda c: c['build']['sourceProvenance'].update(resolvedRepoSource={})]
        for key in ('bucket', 'name', 'generation', 'size', 'md5Hash', 'contentType', 'timeCreated'):
            mutations.append(lambda c, k=key: c['managed_metadata'].update({k: 'wrong'}))
        mutations.append(lambda c: c['managed_metadata'].update(timeCreated='2026-10-18T12:00:00Z'))
        for mutate in mutations:
            c = case(); mutate(c)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError): m.verify_complete(**c)
        c = case(False); c['managed_metadata'] = {}
        with self.assertRaises(ValueError): m.verify_complete(**c)

    def test_build_identity_status_worker_time_and_secrets(self):
        for key, bad in [('name', 'projects/other/locations/us-central1/builds/synthetic'), ('id', 'other'),
                         ('projectId', 'pal-safety-hub'), ('status', 'WORKING'),
                         ('serviceAccount', m.init.contract.RUNTIME), ('startTime', '2026-10-18T12:00:00Z'),
                         ('secrets', [{}]), ('availableSecrets', {'secretManager': [{}]}), ('buildTriggerId', 'trigger')]:
            c = case(); c['build'][key] = bad
            with self.subTest(key=key), self.assertRaises(ValueError): m.verify_complete(**c)

    def test_image_must_be_same_digest_in_exact_repository(self):
        for mutation in (lambda c: c['build']['results']['images'][0].update(digest='sha256:' + 'b' * 64),
                         lambda c: c['build']['results']['images'][0].update(name='us-central1-docker.pkg.dev/other/repo/image'),
                         lambda c: c['build']['results']['images'].append(copy.deepcopy(c['build']['results']['images'][0])),
                         lambda c: c['revision']['containers'][0].update(image=m.IMAGE_PREFIX + 'other@sha256:' + 'a' * 64),
                         lambda c: c['revision']['containers'].append(copy.deepcopy(c['revision']['containers'][0]))):
            c = case(); mutation(c)
            with self.assertRaises(ValueError): m.verify_complete(**c)

    def test_real_v2_service_scoped_revision_identity_not_old_fixture_shape(self):
        for target in ('latestCreatedRevision', 'latestReadyRevision'):
            c = case(); c['run'][target] = c['run'][target].replace('/services/' + m.FIRST.lower(), '')
            with self.assertRaises(ValueError): m.verify_complete(**c)
        for mutate in (lambda c: c['revision'].update(service=c['revision']['service'] + 'other'),
                       lambda c: c['run']['trafficStatuses'][0].update(revision=c['revision']['name'] + 'other'),
                       lambda c: c['after']['serviceConfig'].update(revision='other'),
                       lambda c: c['revision'].update(name=c['revision']['name'].replace(m.FIRST.lower(), 'other'))):
            c = case(); mutate(c)
            with self.assertRaises(ValueError): m.verify_complete(**c)

    def test_disabled_runtime_private_transport_and_immutable_revision_parity(self):
        for mutate in (lambda c: c['revision'].update(serviceAccount='other'),
                       lambda c: c['revision'].update(timeout='300s'),
                       lambda c: c['revision'].update(volumes=[{}]),
                       lambda c: c['revision']['containers'][0]['env'].append({'name': 'SECRET', 'value': 'bad'}),
                       lambda c: c['after']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
                       lambda c: c['policy'].update(bindings=[{'role': 'roles/run.invoker', 'members': ['allUsers']}])):
            c = case(); mutate(c)
            with self.assertRaises(ValueError): m.verify_complete(**c)
        c = case(); c['policy'] = {'etag': 'synthetic'}
        self.assertEqual(m.verify_complete(**c)['configuration'], 'PASS')

    def test_revision_readiness_and_template_image_cannot_be_inferred(self):
        mutations = [lambda c: c['revision'].update(reconciling=True),
                     lambda c: c['revision'].update(generation=True),
                     lambda c: c['revision'].update(observedGeneration='2'),
                     lambda c: c['revision'].update(deleteTime='2026-10-19T12:03:59Z'),
                     lambda c: c['revision'].update(conditions=[]),
                     lambda c: c['revision']['conditions'].append(copy.deepcopy(c['revision']['conditions'][0])),
                     lambda c: c['revision']['conditions'][0].update(state='CONDITION_FAILED'),
                     lambda c: c['run']['template']['containers'][0].update(image=m.IMAGE_PREFIX + 'other:latest')]
        for mutation in mutations:
            c = case(); mutation(c)
            with self.assertRaises(ValueError): m.verify_complete(**c)

    def test_uploaded_reference_can_remain_when_build_resolves_exact_managed_copy(self):
        c = case(); c['after']['buildConfig']['source'] = {'storageSource': copy.deepcopy(m.SOURCE)}
        self.assertEqual(m.verify_complete(**c)['sourceEvidence'], 'MANAGED_GENERATION_METADATA_CHECKSUM')
        c['build']['name'] = c['build']['name'].replace(m.PROJECT, m.NUMBER)
        self.assertEqual(m.verify_complete(**c)['configuration'], 'PASS')

    def test_no_network_process_mutation_or_executor_surface(self):
        tree = ast.parse((ROOT / 'tools/package8-sdk14-first-update-plan.py').read_text())
        imports = {n.names[0].name for n in ast.walk(tree) if isinstance(n, ast.Import)}
        self.assertTrue(imports <= {'copy', 'hashlib', 'json', 're', 'types'})
        calls = {n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        self.assertFalse(calls & {'write_bytes', 'write_text', 'unlink', 'rmdir', 'system', 'run', 'Popen', 'request'})


if __name__ == '__main__': unittest.main()
