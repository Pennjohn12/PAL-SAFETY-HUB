"""Sixth disabled target, real validators and fake IO only; no cloud execution."""
import copy
import importlib.util
import hashlib
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
m=load('center_contract','tools/package8-center-disabled-contract.py')
fixtures=load('center_fifth_fixtures','tests/package8-resume-disabled-contract.test.py')

class Center(unittest.TestCase):
    def setUp(self):
        self.h=fixtures.Resume('test_four_completed_and_two_untouched_all_preserved')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.a5=self.h.args(); self.i5=self.h.i
        self.snapshot=copy.deepcopy(self.h.snapshot)
        self.snapshot['FUNCTIONS_INVENTORY'][4]=copy.deepcopy(self.a5['after'])
        self.snapshot['RUN_CENTRAL'].append({'metadata':{'name':m.FIFTH.lower(),'uid':'fifth'},'spec':{},'status':{}})
        self.before=copy.deepcopy(self.snapshot['FUNCTIONS_INVENTORY'][5])
        self.saved={'before':copy.deepcopy(self.before),'run':copy.deepcopy(self.a5['run']),'policy':copy.deepcopy(self.a5['policy'])}
        self.real5=m.predecessor(); actualbase=m.baseline(self.real5)
        def generic():
            g=actualbase.integration()
            for key in ('AUTHORITY_PINS','RUNTIME_PIN','BASELINES'): setattr(g,key,copy.deepcopy(getattr(self.i5,key)))
            g.plan.TARGET_PINS=copy.deepcopy(self.i5.plan.TARGET_PINS)
            return g
        self.fakebase=types.SimpleNamespace(integration=generic,postcheck=actualbase.postcheck,pinned=actualbase.pinned)
        self.fake5=types.SimpleNamespace(integration=lambda:self.i5,prior=self.real5.prior,
            preserved_adapter=self.real5.preserved_adapter,predecessor=self.real5.predecessor)
        expected=self.i5.flow.plan.digest(self.i5.projection(self.snapshot,after=True))
        for name,value in (('predecessor',lambda:self.fake5),('baseline',lambda _:self.fakebase),
            ('prior',lambda:copy.deepcopy(self.saved)),('PROTECTED_PIN',expected),
            ('TARGET_PIN',self.i5.flow.plan.digest({k:self.before.get(k) for k in self.i5.plan.corrected.SELECTED})),
            ('FIFTH_PIN',self.i5.flow.plan.digest(self.i5.flow.context.function_record(self.a5['after'],m.FIFTH)[0]))):
            p=patch.object(m,name,value); p.start(); self.addCleanup(p.stop)
        self.i=m.integration(); self.payload=self.h.payload; self.metadata=self.h.metadata

    def prepare(self): return self.i.prepare(self.before,self.snapshot,self.payload,self.metadata)

    def args(self):
        a=json.loads(json.dumps({k:v for k,v in self.a5.items() if k!='payload'})
            .replace('resumeMyEmployeeLinkOperationV1',m.NEXT).replace('resumemyemployeelinkoperationv1',m.NEXT.lower())
            .replace('resume_my_employee_link_operation_v1','get_my_linked_employee_center_v2'))
        a['payload']=self.payload; a['prepared']=self.prepare()
        a['after']['createTime']=self.before['createTime']
        a['after']['labels']=copy.deepcopy(a['prepared']['request']['body']['labels'])
        a['after']['serviceConfig'].update(copy.deepcopy(a['prepared']['request']['body']['serviceConfig']))
        return a

    def final(self,a):
        final=copy.deepcopy(self.snapshot); final['FUNCTIONS_INVENTORY'][5]=copy.deepcopy(a['after'])
        final['RUN_CENTRAL'].append({'metadata':{'name':m.NEXT.lower()},'spec':{},'status':{}})
        return final

    def test_five_completed_one_untouched_and_frozen_residual(self):
        a=self.args(); final=self.final(a)
        self.assertEqual(len(self.i.COMPLETED_PINS),5)
        self.assertTrue(self.i.verify_final(a['prepared'],final,a['after'],self.payload,self.metadata)['sixOtherFunctionsPreserved'])
        for k in (0,1,2,3,4,6):
            bad=copy.deepcopy(final); bad['FUNCTIONS_INVENTORY'][k]['updateTime']='drift'
            with self.assertRaises(ValueError): self.i.verify_final(a['prepared'],bad,a['after'],self.payload,self.metadata)
        for k in range(5):
            bad=copy.deepcopy(self.snapshot); bad['RUN_CENTRAL'][k]['metadata']['uid']='drift'
            with self.assertRaises(ValueError): self.i.prepare(self.before,bad,self.payload,self.metadata)
        bad=copy.deepcopy(self.snapshot); bad['RUN_CENTRAL'].append({'metadata':{'name':m.NEXT.lower()},'spec':{},'status':{}})
        with self.assertRaises(ValueError): self.i.prepare(self.before,bad,self.payload,self.metadata)

    def test_exact_request_body_source_and_target_no_caller_authority(self):
        prepared=self.prepare(); self.i.verify_before_patch(prepared,self.before,self.payload,self.metadata)
        for key in self.i.plan.corrected.SELECTED:
            before=copy.deepcopy(self.before); before[key]='changed'
            with self.assertRaises(ValueError): self.i.plan.prepare_request(m.NEXT,before,self.payload,self.metadata)
        for key in ('name','buildConfig','serviceConfig','labels'):
            bad=copy.deepcopy(prepared); bad['request']['body'][key]='injected'
            with self.assertRaises(ValueError): self.i.verify_before_patch(bad,self.before,self.payload,self.metadata)
        for target in (m.FIFTH,'submitLinkedEmployeeFieldFormV2'):
            with self.assertRaises(ValueError): self.i.plan.prepare_request(target,self.before,self.payload,self.metadata)
        with self.assertRaises(ValueError): self.i.prepare(self.before,self.snapshot,self.payload+b'bad',self.metadata)
        bad=copy.deepcopy(self.metadata); bad['generation']='1'
        with self.assertRaises(ValueError): self.i.prepare(self.before,self.snapshot,self.payload,bad)

    def test_actual_provider_and_one_run_flow_with32_poll_cap(self):
        a=self.args(); result=m.postcheck(self.i).verify(**a)
        self.assertEqual(result['status'],'LOCAL_NEXT_TARGET_PROVIDER_LINKS_MATCH')
        self.assertFalse(result['independentImageAttestationVerified']); self.assertFalse(result['releaseReady'])
        Once=m.sequence(self.i); self.assertEqual(Once.run.__globals__['MAX_POLLS'],32)
        flowfixture=fixtures.fixtures.fixtures.flow_fixture
        harness=types.SimpleNamespace(args=a,harness=types.SimpleNamespace(snapshot=self.snapshot))
        with patch.object(flowfixture.m,'integration',self.i): io=flowfixture.MemoryIO(harness)
        io.final_snapshot=self.final(a); runner=Once()
        self.assertEqual(runner.run(io,self.payload,a['source_byte_receipt'])['status'],'LOCAL_NEXT_DISABLED_FLOW_MATCH')
        self.assertEqual(io.events.count('patch'),1)
        self.assertEqual(runner.run(io,self.payload,a['source_byte_receipt'])['phase'],'ALREADY_USED')
        self.assertEqual(Once().run(io,self.payload,a['source_byte_receipt'])['phase'],'CLAIM')

    def test_actual_saved_loader_fifth_binding_target_hash_and_empty_policy(self):
        core=load('center_saved_core','tools/package8-next-preservation-read.py')
        receipt={'status':'LOCAL_NEXT_DISABLED_FLOW_MATCH','function':self.i5.identity(),'patchAttempts':1,
            'retryAllowed':False,'package8Complete':False,'releaseReady':False,
            'preservation':{'targetSelectedSha256':m.FIFTH_PIN,'sixOtherFunctionsPreserved':True},
            'checks':{'status':'LOCAL_NEXT_TARGET_PROVIDER_LINKS_MATCH'},'operation':self.a5['completed_operation']['name']}
        obs={'completedOperation':self.a5['completed_operation'],'observedAt':self.a5['completed'],
            'values':{k:self.a5[k] for k in ('after','run','policy','build','revision','managed_metadata')},'capturedBeforePostcheck':True}
        raw={'receipt.json':core.canonical(receipt),'readback-observations.json':core.canonical(obs),
            'cli-024.json':core.canonical(self.snapshot['FUNCTIONS_INVENTORY'])}
        fake=types.SimpleNamespace(directory=lambda p:None,read=lambda p,cap=core.CAP:raw[p.name],parse=core.parse)
        actual=load('center_actual_saved','tools/package8-center-disabled-contract.py').prior
        actual=types.FunctionType(actual.__code__,m.__dict__)
        with patch.object(m,'pinned',return_value=fake),patch.object(m,'RECEIPT_SHA',hashlib.sha256(raw['receipt.json']).hexdigest()), \
             patch.object(m,'OBSERVATION_SHA',hashlib.sha256(raw['readback-observations.json']).hexdigest()):
            self.assertEqual(actual(),self.saved)
            original=raw['readback-observations.json']
            for policy in ({},{'etag':'fixed','version':3}):
                candidate=copy.deepcopy(obs); candidate['values']['policy']=policy
                raw['readback-observations.json']=core.canonical(candidate)
                with patch.object(m,'OBSERVATION_SHA',hashlib.sha256(raw['readback-observations.json']).hexdigest()):
                    self.assertEqual(actual(),{**self.saved,'policy':policy})
            raw['readback-observations.json']=original+b' '
            with self.assertRaisesRegex(ValueError,'RESUME_SAVED_HASH'): actual()
            raw['readback-observations.json']=original
            inv=copy.deepcopy(self.snapshot['FUNCTIONS_INVENTORY']); inv[5]['labels']['bad']='injected'
            raw['cli-024.json']=core.canonical(inv)
            with self.assertRaisesRegex(ValueError,'RESUME_SAVED_TARGET'): actual()

    def transport(self,status=200,drift=None):
        owner=self; self.requests=[]; self.retained=[]; self.response_reads=0
        class Original:
            def __init__(self):
                self.claimed=True; self.token='M'*32; self.snapshots=0; self.target_reads=1
                self.collected=False; self.http=0; self.i=owner.i
                self.upload=types.SimpleNamespace(parse=json.loads)
            def snapshot(self): self.snapshots+=1; return {'fixed':'snapshot'}
            def budget(self): pass
            def retain(self,name,value): owner.retained.append((name,copy.deepcopy(value)))
        class Connection:
            def __init__(self,host,**kwargs): owner.assertEqual(host,'run.googleapis.com'); owner.assertEqual(kwargs['timeout'],30)
            def request(self,method,path,headers):
                owner.assertEqual(method,'GET'); owner.requests.append(path)
                self.source='fourth' if '/relinkemployeeidentityv1' in path else 'fifth'
                self.key='policy' if ':getIamPolicy' in path else 'run'
                service='relinkemployeeidentityv1' if self.source=='fourth' else m.FIFTH.lower()
                base='/v2/projects/pal-safety-hub-staging/locations/us-central1/services/'+service
                owner.assertIn(path,(base,base+':getIamPolicy?options.requestedPolicyVersion=3'))
            def getresponse(self): self.status=status; return self
            def getheader(self,k,d): return d
            def read(self,cap):
                owner.response_reads+=1
                saved=owner.i.SAVED_FOURTH if self.source=='fourth' else owner.i.SAVED_FIFTH
                value=copy.deepcopy(saved[self.key])
                if drift==self.source+':'+self.key: value['drift']=True
                return json.dumps(value).encode()
            def close(self): pass
        p=patch.object(m.http.client,'HTTPSConnection',Connection); p.start(); self.addCleanup(p.stop)
        return m.preserved_adapter(self.real5.preserved_adapter(Original))()

    def test_all_eight_exact_preservation_gets_retained_before_comparison(self):
        io=self.transport(); self.assertEqual(io.snapshot(),{'fixed':'snapshot'})
        io.collected=True; self.assertEqual(io.snapshot(),{'fixed':'snapshot'})
        self.assertEqual((io.http,len(self.requests),len(self.retained)),(8,8,8))
        self.assertEqual(self.requests[:4],self.requests[4:])
        self.assertEqual([n for n,_ in self.retained],[f'http-{n:03}.json' for n in range(1,9)])

    def test_any_fourth_fifth_policy_run_drift_redirect_budget_order_terminal(self):
        for drift in ('fourth:run','fourth:policy','fifth:run','fifth:policy'):
            io=self.transport(drift=drift)
            with self.assertRaises(ValueError): io.snapshot()
            self.assertEqual(len(self.requests),len(self.retained))
        io=self.transport(status=302)
        with self.assertRaises(ValueError): io.snapshot()
        self.assertEqual((len(self.requests),self.response_reads),(1,0))
        io=self.transport(); io.http=55
        with self.assertRaises(ValueError): io.snapshot()
        self.assertEqual(len(self.requests),1)
        io=self.transport()
        with self.assertRaises(ValueError): io.preserve_fifth()
        self.assertEqual(len(self.requests),0)

if __name__=='__main__': unittest.main()
