"""Fourth-target regressions against actual validators and synthetic IO only."""
import copy
import importlib.util
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
m=load('relink_contract','tools/package8-relink-disabled-contract.py')
fixtures=load('relink_fixtures','tests/package8-revoke-disabled-contract.test.py')

class Relink(unittest.TestCase):
    def setUp(self):
        self.h=fixtures.RevokeTests('test_exact_next_target_and_two_completed_pins_without_historical_mutation')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.provider=self.h.provider_args()
        self.snapshot=copy.deepcopy(self.h.snapshot); old=self.h.i
        third=self.snapshot['FUNCTIONS_INVENTORY'][2]; third['state']='ACTIVE'
        third['serviceConfig']=old.plan.corrected.init.desired_service(m.THIRD,old.plan.corrected.CONFIG)
        self.snapshot['RUN_CENTRAL'].append({'metadata':{'name':m.THIRD.lower(),'uid':'third'},'spec':{},'status':{}})
        pin=old.flow.plan.digest(old.flow.context.function_record(third,m.THIRD)[0])
        self.bound={'schema':'P8_COMPLETED_REVOKE_READBACK_V1','target':m.THIRD,'selectedSha256':pin,'readbackResultSha256':'a'*64}
        base=m.baseline()
        fake=types.SimpleNamespace(integration=lambda:old,COMPLETED_PINS=dict(old.COMPLETED_PINS),postcheck=base.postcheck,pinned=base.pinned)
        p=patch.object(m,'baseline',return_value=fake); p.start(); self.addCleanup(p.stop)
        self.i=m.integration(self.bound); self.before=copy.deepcopy(self.snapshot['FUNCTIONS_INVENTORY'][3])
        self.payload=fixtures.fixtures.PAYLOAD; self.metadata=dict(self.i.plan.SOURCE_METADATA)

    def prepare(self): return self.i.prepare(self.before,self.snapshot,self.payload,self.metadata)

    def final(self):
        p=self.prepare(); s=copy.deepcopy(self.snapshot); after=copy.deepcopy(self.before)
        after['state']='ACTIVE'; after['serviceConfig']=self.i.plan.corrected.init.desired_service(m.NEXT,self.i.plan.corrected.CONFIG)
        s['FUNCTIONS_INVENTORY'][3]=copy.deepcopy(after)
        s['RUN_CENTRAL'].append({'metadata':{'name':m.NEXT.lower()},'spec':{},'status':{}})
        return p,s,after

    def args(self):
        a=json.loads(json.dumps({k:v for k,v in self.provider.items() if k!='payload'})
            .replace('revokeEmployeeLinkV1',m.NEXT).replace('revokeemployeelinkv1',m.NEXT.lower())
            .replace('revoke_employee_link_v1','relink_employee_identity_v1'))
        a['payload']=self.payload; a['prepared']=self.prepare()
        a['after']['createTime']=self.before['createTime']
        a['after']['labels']=copy.deepcopy(a['prepared']['request']['body']['labels'])
        a['after']['serviceConfig'].update(copy.deepcopy(a['prepared']['request']['body']['serviceConfig']))
        return a

    def test_exact_fourth_request_and_six_other_function_preservation(self):
        p,s,after=self.final()
        self.assertEqual(self.i.identity().rsplit('/',1)[-1],m.NEXT)
        self.assertEqual(set(self.i.COMPLETED_PINS),{'createEmployeeLinkPendingV1','approveEmployeeLinkV1',m.THIRD})
        self.i.verify_before_patch(p,self.before,self.payload,self.metadata)
        result=self.i.verify_final(p,s,after,self.payload,self.metadata)
        self.assertTrue(result['sixOtherFunctionsPreserved']); self.assertFalse(result['releaseReady'])
        for name in ('createEmployeeLinkPendingV1','approveEmployeeLinkV1',m.THIRD,'resumeMyEmployeeLinkOperationV1',m.NEXT.lower()):
            with self.assertRaises(ValueError): self.i.identity(name)
        for index in (0,1,2,4,5,6):
            bad=copy.deepcopy(s); bad['FUNCTIONS_INVENTORY'][index]['updateTime']='drift'
            with self.assertRaises(ValueError): self.i.verify_final(p,bad,after,self.payload,self.metadata)

    def test_mandatory_binding_no_default_or_claimed_authority(self):
        for mutate in (lambda b:b.pop('readbackResultSha256'),lambda b:b.update(extra=True),
            lambda b:b.update(target=m.NEXT),lambda b:b.update(selectedSha256='0'*64),
            lambda b:b.update(readbackResultSha256='not a digest')):
            bad=copy.deepcopy(self.bound); mutate(bad)
            with self.assertRaises(ValueError): m.binding(bad)
        with self.assertRaises(TypeError): m.integration()
        for key in ('buildAuthorized','deploymentAuthorized','sourceReuseAuthorized','freshObservationVerified','releaseReady'):
            self.assertFalse(self.prepare()[key])

    def test_actual_provider_links_new_healthy_revision_and_private_policy(self):
        a=self.args(); original=copy.deepcopy(a); checker=m.postcheck(self.i)
        result=checker.verify(**a)
        self.assertEqual(result['status'],'LOCAL_NEXT_TARGET_PROVIDER_LINKS_MATCH')
        self.assertFalse(result['independentImageAttestationVerified']); self.assertFalse(result['releaseReady'])
        self.assertEqual(a,original)
        for mutate in (lambda b:b['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]),
            lambda b:b['revision']['conditions'][0].update(state='CONDITION_FAILED'),
            lambda b:b['completed_operation']['metadata'].update(target=self.i.identity(m.NEXT)+'wrong'),
            lambda b:b['after']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled')):
            bad=copy.deepcopy(a); mutate(bad)
            with self.assertRaises(ValueError): checker.verify(**bad)

    def test_actual_one_use_sequence_no_replay_or_automatic_retry(self):
        a=self.args(); harness=types.SimpleNamespace(args=a,harness=types.SimpleNamespace(snapshot=self.snapshot))
        with patch.object(fixtures.flow_fixture.m,'integration',self.i):
            io=fixtures.flow_fixture.MemoryIO(harness)
        io.final_snapshot=copy.deepcopy(self.snapshot); io.final_snapshot['FUNCTIONS_INVENTORY'][3]=copy.deepcopy(a['after'])
        io.final_snapshot['RUN_CENTRAL'].append({'metadata':{'name':m.NEXT.lower()},'spec':{},'status':{}})
        Once=m.sequence(self.i); runner=Once()
        result=runner.run(io,self.payload,a['source_byte_receipt'])
        self.assertEqual(result['status'],'LOCAL_NEXT_DISABLED_FLOW_MATCH',result)
        self.assertEqual(io.events.count('patch'),1); self.assertEqual(io.snapshot_count,2)
        self.assertEqual(runner.run(io,self.payload,a['source_byte_receipt'])['phase'],'ALREADY_USED')
        self.assertEqual(Once().run(io,self.payload,a['source_byte_receipt'])['phase'],'CLAIM')
        self.assertEqual(io.events.count('patch'),1)

    def test_no_transport_executor_or_legacy_changes(self):
        text=(ROOT/'tools/package8-relink-disabled-contract.py').read_text()
        for word in ('http.client','subprocess','def runtime(',"__name__=='__main__'",'unlink('): self.assertNotIn(word,text)
        with self.assertRaises(ValueError): m.postcheck(types.SimpleNamespace(NEXT=m.THIRD))

if __name__=='__main__': unittest.main()
