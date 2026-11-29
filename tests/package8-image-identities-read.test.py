import hashlib
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('identities',ROOT/'tools/package8-image-identities-read.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.plan = types.SimpleNamespace(digest=lambda v:hashlib.sha256(json.dumps(v,sort_keys=True,separators=(',',':')).encode()).hexdigest())

    def test_prefix_name_and_digest_are_independent(self):
        ref = m.IMAGE_PREFIX+'generated__function/image:version_1@sha256:'+'a'*64
        result = m.identity(ref,self.plan)
        self.assertTrue(result['repositoryPrefixMatches']); self.assertTrue(result['syntaxValid']); self.assertTrue(result['immutable'])
        for value in ('SENSITIVE_FOREIGN',m.IMAGE_PREFIX+'name?token=SENSITIVE',m.IMAGE_PREFIX+'../../escape',m.IMAGE_PREFIX+'name/../../escape',m.IMAGE_PREFIX+'a'*2049):
            result = m.identity(value,self.plan)
            self.assertFalse(result['syntaxValid']); self.assertNotIn('SENSITIVE',json.dumps(result))

    def test_step_candidates_are_bounded_and_not_acceptance(self):
        ref = m.IMAGE_PREFIX+'generated__function:latest'
        result = m.candidates({'arbitrary_secret_key':'SENSITIVE_VALUE','metadata':{'image':ref,'digest':'sha256:'+'b'*64},'opaque_token':'c'*64},self.plan,json.loads,'sha256:'+'b'*64)
        self.assertEqual(result['sameObjectPairs'][0]['reference'],ref)
        self.assertTrue(result['sameObjectPairs'][0]['matchesRevisionDigest'])
        self.assertNotIn('b'*64,json.dumps(result)); self.assertNotIn('c'*64,json.dumps(result))
        self.assertFalse(result['acceptanceCredit']); self.assertNotIn('SENSITIVE',json.dumps(result))
        with self.assertRaises(ValueError): m.candidates(list(range(513)),self.plan,json.loads)
        with self.assertRaises(ValueError): m.candidates([m.IMAGE_PREFIX+'image'+str(i) for i in range(17)],self.plan,json.loads)

    def test_actual_resource_binding_three_gets_and_build_drift_stops_after_one(self):
        function = 'projects/pal-safety-hub-staging/locations/us-central1/functions/createEmployeeLinkPendingV1'
        service = 'projects/pal-safety-hub-staging/locations/us-central1/services/createemployeelinkpendingv1'
        revision = service+'/revisions/createemployeelinkpendingv1-00001-abc'
        build = 'projects/pal-safety-hub-staging/locations/us-central1/builds/test'
        ref = m.IMAGE_PREFIX+'generated__function@sha256:'+'c'*64
        plan_spec = importlib.util.spec_from_file_location('pinned_plan',ROOT/'tools/package8-sdk14-first-update-plan.py')
        plan = importlib.util.module_from_spec(plan_spec); plan_spec.loader.exec_module(plan)
        calls = []
        def api(host,path,body=None,method='GET'):
            calls.append((host,path,method))
            if host == 'cloudfunctions.googleapis.com': return {'name':function,'buildConfig':{'build':build},'serviceConfig':{'service':service,'revision':revision.rsplit('/',1)[1]}}
            if host == 'cloudbuild.googleapis.com': return {'name':build,'results':{'buildStepResults':{'build':{'image':ref}},'buildStepOutputs':['not-base64']}}
            return {'name':revision,'containers':[{'image':ref}]}
        io = types.SimpleNamespace(plan=plan,api=api)
        with patch.object(m,'BUILD_SHA',plan.digest(build)),patch.object(m,'REVISION_SHA',plan.digest(revision)),patch.object(m,'IMAGE_SHA',plan.digest(ref)):
            result = m.collect(io,json.loads,{})
            self.assertEqual(len(calls),3); self.assertFalse(result['deploymentChainVerified'])
            self.assertTrue(result['revisionImage']['syntaxValid'])
        calls.clear()
        with self.assertRaises(ValueError): m.collect(io,json.loads,{})
        self.assertEqual(len(calls),1)

    def test_actual_cloudio_session_three_gets_and_private_evidence_no_mutation(self):
        def load(name,path):
            spec = importlib.util.spec_from_file_location(name,ROOT/path)
            module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module
        fixtures = load('fixture_integration','tests/package8-corrected-update-integration.test.py')
        fixtures.IntegrationTests.setUp(self)
        base = load('runner','tools/package8-corrected-update-run.py').adapter()
        harness = load('harness','tests/package8-sdk14-first-update-run.test.py')
        self.c['build']['results'].update(buildStepResults={'build':{'image':m.IMAGE_PREFIX+'generated__name:version_1'}},buildStepOutputs=[''])
        transport = harness.FakeTransport(self.c,self.snap); transport.updated=True
        reader = types.SimpleNamespace(ROOT=Path('/private'),require=m.require,
            load=lambda:(base,self.flow,harness.upload,transport,fixtures.PAYLOAD))
        saved=[]
        class Sink:
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def write(self,raw): saved.append(raw); return len(raw)
            def flush(self): pass
            def fileno(self): return 1
        with patch.object(harness,'r',base),patch.object(harness,'flow',self.flow),patch.object(harness.f,'m',self.flow), \
             patch.object(harness.upload,'http_once',transport.http_once),patch.object(base,'directory'), \
             patch.object(m.os,'open',return_value=1),patch.object(m.os,'fdopen',return_value=Sink()), \
             patch.object(m.os,'fsync'),patch.object(m.os,'O_NOFOLLOW',0,create=True), \
             patch.object(m,'BUILD_SHA',self.flow.plan.digest(self.flow.plan.resource(self.c['after']['buildConfig']['build'],'builds'))), \
             patch.object(m,'REVISION_SHA',self.flow.plan.digest(self.c['revision']['name'])), \
             patch.object(m,'IMAGE_SHA',self.flow.plan.digest(self.c['revision']['containers'][0]['image'])), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            code=m.main(reader)
        result=json.loads(output.getvalue().split('P8_IMAGE_IDENTITIES|')[1])
        self.assertEqual(code,0,result); self.assertEqual(result['httpGets'],3); self.assertEqual(result['cli'],4)
        self.assertFalse(result['deploymentChainVerified']); self.assertFalse(result['buildPerformed'])
        self.assertEqual(len(saved),2); self.assertNotIn('Bearer',b''.join(saved).decode())

if __name__ == '__main__': unittest.main()
