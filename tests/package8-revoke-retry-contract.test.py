"""Current-state request, provider checks and one-use flow; synthetic IO only."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


m=load('retry_contract','tools/package8-revoke-retry-contract.py')
fixtures=load('retry_existing_fixtures','tests/package8-revoke-disabled-contract.test.py')


class Retry(unittest.TestCase):
    def setUp(self):
        self.h=fixtures.RevokeTests('test_exact_next_target_and_two_completed_pins_without_historical_mutation')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.old=m.baseline(); self.i0=self.h.i
        p,self.snapshot,self.before=self.h.final()
        self.before['labels']=copy.deepcopy(p['request']['body']['labels'])
        self.snapshot['FUNCTIONS_INVENTORY'][2]=copy.deepcopy(self.before)
        self.payload=fixtures.fixtures.PAYLOAD; self.metadata=dict(self.i0.plan.SOURCE_METADATA)
        self.body=copy.deepcopy(p['request']['body'])
        fake=types.SimpleNamespace(integration=lambda:self.i0,pinned=self.old.pinned,postcheck=self.old.postcheck)
        for name,value in (
            ('baseline',lambda:fake),
            ('TARGET_PIN',self.i0.plan.corrected.digest({k:self.before.get(k) for k in self.i0.plan.corrected.SELECTED})),
            ('BODY_PIN',self.i0.flow.plan.digest(self.body)),
            ('PROTECTED_PIN',self.i0.flow.plan.digest(self.i0.projection(self.snapshot,after=True)))):
            pch=patch.object(m,name,value); pch.start(); self.addCleanup(pch.stop)
        self.i=m.integration()

    def prepare(self): return self.i.prepare(self.before,self.snapshot,self.payload,self.metadata)

    def test_exact_repeated_request_and_no_authority_promotion(self):
        original=copy.deepcopy(self.before); p=self.prepare()
        self.assertEqual(p['request']['body'],self.body)
        self.assertEqual(p['request']['before']['state'],'ACTIVE')
        self.i.verify_before_patch(p,self.before,self.payload,self.metadata)
        self.assertEqual(self.before,original)
        for key in ('sourceReuseAuthorized','buildAuthorized','freshObservationVerified','deploymentAuthorized','releaseReady'):
            self.assertIs(p[key],False)
        for target in ('approveEmployeeLinkV1','relinkEmployeeIdentityV1','revokeemployeelinkv1'):
            with self.assertRaises(ValueError): self.i.plan.prepare_request(target,self.before,self.payload,self.metadata)

    def test_current_target_body_source_and_authority_drift_denied(self):
        for mutate in (
            lambda a:a['before'].update(updateTime='drift'),
            lambda a:a['before'].update(state='FAILED'),
            lambda a:a['before']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
            lambda a:a['snapshot']['FUNCTIONS_INVENTORY'][0].update(state='FAILED'),
            lambda a:a['snapshot']['FUNCTIONS_INVENTORY'][1].update(updateTime='drift'),
            lambda a:a['snapshot']['FUNCTIONS_INVENTORY'][3].update(state='ACTIVE'),
            lambda a:a['snapshot']['runtimeKeys'].append({'name':'key'}),
            lambda a:a['metadata'].update(generation='1')):
            a=copy.deepcopy(dict(before=self.before,snapshot=self.snapshot,metadata=self.metadata)); mutate(a)
            with self.assertRaises(ValueError): self.i.prepare(a['before'],a['snapshot'],self.payload,a['metadata'])
        self.i.plan.BODY_PIN='0'*64
        with self.assertRaises(ValueError): self.prepare()

    def args(self):
        a=self.h.provider_args(); a['prepared']=self.prepare()
        a['after']['labels']=copy.deepcopy(self.body['labels'])
        return a

    def test_actual_active_prior_provider_verifier_and_failed_revision_denials(self):
        a=self.args(); checker=m.postcheck(self.i)
        result=checker.verify(**a)
        self.assertEqual(result['status'],'LOCAL_NEXT_TARGET_PROVIDER_LINKS_MATCH')
        self.assertFalse(result['releaseReady']); self.assertFalse(result['independentImageAttestationVerified'])
        for mutate in (
            lambda c:c['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]),
            lambda c:c['revision']['conditions'][0].update(state='CONDITION_FAILED'),
            lambda c:c['completed_operation']['metadata'].update(target='projects/pal-safety-hub-staging/locations/us-central1/functions/approveEmployeeLinkV1'),
            lambda c:c['build']['results'].update(buildStepResults={'build':'old-flat-shape'})):
            bad=copy.deepcopy(a); mutate(bad)
            with self.assertRaises(ValueError): checker.verify(**bad)

    def memory(self,args):
        harness=types.SimpleNamespace(args=args,harness=types.SimpleNamespace(snapshot=self.snapshot))
        io=fixtures.flow_fixture.MemoryIO(harness)
        io.before_snapshot=copy.deepcopy(self.snapshot); io.final_snapshot=copy.deepcopy(self.snapshot)
        io.final_snapshot['FUNCTIONS_INVENTORY'][2]=copy.deepcopy(args['after'])
        return io

    def test_actual_one_use_sequence_and_postcheck_no_automatic_retry(self):
        args=self.args(); io=self.memory(args); Once=m.sequence(self.i); runner=Once()
        result=runner.run(io,self.payload,args['source_byte_receipt'])
        self.assertEqual(result['status'],'LOCAL_NEXT_DISABLED_FLOW_MATCH',result)
        self.assertEqual(io.events.count('patch'),1); self.assertEqual(io.snapshot_count,2)
        self.assertEqual(runner.run(io,self.payload,args['source_byte_receipt'])['phase'],'ALREADY_USED')
        self.assertEqual(Once().run(io,self.payload,args['source_byte_receipt'])['phase'],'CLAIM')
        io=self.memory(args); io.args['policy']['bindings']=[{'role':'roles/run.invoker','members':['allUsers']}]
        result=Once().run(io,self.payload,args['source_byte_receipt'])
        self.assertEqual(result['phase'],'POSTCHECK'); self.assertEqual(io.events.count('patch'),1)
        io=self.memory(args); io.never_done=True
        result=Once().run(io,self.payload,args['source_byte_receipt'])
        self.assertEqual(result['phase'],'POLL'); self.assertEqual(io.events.count('poll'),38)
        self.assertEqual(io.events.count('patch'),1)

    def test_real_adapter_override_requires_exact_failed_service_private_policy_before_patch(self):
        run={'name':'synthetic-failed-service','terminalCondition':{'state':'CONDITION_FAILED'}}
        policy={'version':3,'etag':'synthetic-private'}
        class Original:
            def __init__(self):
                self.snapshots=0; self.target_reads=1; self.patch_attempts=0
                self.i=types.SimpleNamespace(NEXT=m.NEXT); self.routes={}; self.events=[]
                self.p=types.SimpleNamespace(canonical=self.i0canonical)
            def snapshot(self): self.snapshots+=1; return {'selected':'snapshot'}
            def _exchange(self,label): self.events.append(label); return copy.deepcopy(run if label=='run' else policy)
            def save(self,name,value): self.events.append(name)
        Original.i0canonical=staticmethod(self.i0.flow.plan.canonical)
        class Memory(m.guarded_adapter(Original)):
            def save(self,name,value): self.events.append(name)
        digest=lambda v:hashlib.sha256(self.i0.flow.plan.canonical(v)+b'\n').hexdigest()
        with patch.object(m,'RUN_PIN',digest(run)),patch.object(m,'POLICY_PIN',digest(policy)):
            obj=Memory(); self.assertEqual(obj.snapshot(),{'selected':'snapshot'})
            self.assertEqual(obj.events,['run','retry-preflight-run.json','privatePolicy','retry-preflight-policy.json'])
            obj.snapshot(); self.assertEqual(len(obj.events),4)
            self.assertIn('/services/revokeemployeelinkv1:getIamPolicy?',obj.routes['privatePolicy'][1])
            for key in ('RUN_PIN','POLICY_PIN'):
                with patch.object(m,key,'0'*64):
                    with self.assertRaises(ValueError): Memory().snapshot()

    def test_live_pins_and_old_contract_unchanged(self):
        body=(ROOT/'tools/package8-revoke-retry-contract.py').read_text()
        for pin in ('0aed5a5f3850c647dadef7f5deacff2dbd4e445e268b61a293acc3c5b6c06178',
                    '5d6ffb93deef837fe0cd21ea07a9fe99b23a1f3d11419937d2389ee144968fe5',
                    '8c08ffbe1185f4a719d52a7dddad8a7b451e3f4de37c093869960427835713aa'):
            self.assertIn(pin,body)
        self.assertEqual(hashlib.sha256((ROOT/'tools/package8-revoke-disabled-contract.py').read_bytes()).hexdigest(),
            '13521332695920fb5f8d8a0c5255e3e987263b247209feb0537428f8a66457b0')
        self.assertNotIn('http.client',body)


if __name__=='__main__': unittest.main()
