"""Fifth target, chained preservation and exact read-only extra GETs; fake IO."""
import copy
import hashlib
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
m=load('resume_contract','tools/package8-resume-disabled-contract.py')
fixtures=load('resume_existing_fixtures','tests/package8-relink-disabled-contract.test.py')

class Resume(unittest.TestCase):
    def test_saved_private_policy_omitted_empty_and_nonempty_authority(self):
        for value in ({},{'etag':'fixed'},{'version':3,'etag':'fixed','auditConfigs':[]},{'bindings':[]}):
            before=copy.deepcopy(value)
            m.private_policy(value)
            self.assertEqual(value,before)
        for value in (None,[],{'bindings':None},{'bindings':{}},{'bindings':False},
            {'bindings':[{'role':'roles/run.invoker','members':['allUsers']}]},
            {'bindings':[{'role':'roles/run.invoker','members':['user:example@example.invalid']}]},
            {'bindings':[],'unexpected':'field'}):
            with self.assertRaisesRegex(ValueError,'RESUME_SAVED_POLICY'): m.private_policy(value)

    def setUp(self):
        self.h=fixtures.Relink('test_exact_fourth_request_and_six_other_function_preservation')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.a4=self.h.args(); self.i4=self.h.i
        self.snapshot=copy.deepcopy(self.h.snapshot)
        self.snapshot['FUNCTIONS_INVENTORY'][3]=copy.deepcopy(self.a4['after'])
        self.snapshot['RUN_CENTRAL'].append({'metadata':{'name':m.FOURTH.lower(),'uid':'fourth'},'spec':{},'status':{}})
        self.before=copy.deepcopy(self.snapshot['FUNCTIONS_INVENTORY'][4])
        self.saved={'before':copy.deepcopy(self.before),'run':copy.deepcopy(self.a4['run']),'policy':copy.deepcopy(self.a4['policy'])}
        self.original_predecessor=m.predecessor(); actualbase=self.original_predecessor.baseline().baseline()
        original_projection=self.i4.projection
        expected=self.i4.flow.plan.digest(original_projection(self.snapshot,after=True))
        def previous_projection(s,after=False):
            value=original_projection(s,after)
            if self.i4.flow.plan.digest(value)!=expected: raise ValueError('SYNTHETIC_PRIOR_RESIDUAL_DRIFT')
            return value
        self.i4.projection=previous_projection
        def generic():
            g=actualbase.integration()
            for key in ('AUTHORITY_PINS','RUNTIME_PIN','BASELINES'): setattr(g,key,copy.deepcopy(getattr(self.i4,key)))
            g.COMPLETED_PINS={k:v for k,v in self.i4.COMPLETED_PINS.items() if k in ('createEmployeeLinkPendingV1','approveEmployeeLinkV1')}
            g.plan.TARGET_PINS=copy.deepcopy(self.i4.plan.TARGET_PINS)
            return g
        fakebase=types.SimpleNamespace(integration=generic,postcheck=actualbase.postcheck,pinned=actualbase.pinned)
        fake=types.SimpleNamespace(integration=lambda:self.i4,baseline=lambda:types.SimpleNamespace(baseline=lambda:fakebase),
            retained_adapter=self.original_predecessor.retained_adapter)
        for name,value in (('predecessor',lambda:fake),('prior',lambda:copy.deepcopy(self.saved)),
            ('TARGET_PIN',self.i4.flow.plan.digest({k:self.before.get(k) for k in self.i4.plan.corrected.SELECTED})),
            ('FOURTH_PIN',self.i4.flow.plan.digest(self.i4.flow.context.function_record(self.a4['after'],m.FOURTH)[0]))):
            p=patch.object(m,name,value); p.start(); self.addCleanup(p.stop)
        self.i=m.integration(); self.payload=self.h.payload; self.metadata=self.h.metadata

    def prepare(self): return self.i.prepare(self.before,self.snapshot,self.payload,self.metadata)

    def args(self):
        a=json.loads(json.dumps({k:v for k,v in self.a4.items() if k!='payload'})
            .replace('relinkEmployeeIdentityV1',m.NEXT).replace('relinkemployeeidentityv1',m.NEXT.lower())
            .replace('relink_employee_identity_v1','resume_my_employee_link_operation_v1'))
        a['payload']=self.payload; a['prepared']=self.prepare()
        a['after']['createTime']=self.before['createTime']
        a['after']['labels']=copy.deepcopy(a['prepared']['request']['body']['labels'])
        a['after']['serviceConfig'].update(copy.deepcopy(a['prepared']['request']['body']['serviceConfig']))
        return a

    def test_four_completed_and_two_untouched_all_preserved(self):
        a=self.args(); final=copy.deepcopy(self.snapshot)
        final['FUNCTIONS_INVENTORY'][4]=copy.deepcopy(a['after'])
        final['RUN_CENTRAL'].append({'metadata':{'name':m.NEXT.lower()},'spec':{},'status':{}})
        self.assertEqual(len(self.i.COMPLETED_PINS),4)
        result=self.i.verify_final(a['prepared'],final,a['after'],self.payload,self.metadata)
        self.assertTrue(result['sixOtherFunctionsPreserved']); self.assertFalse(result['releaseReady'])
        for k in (0,1,2,3,5,6):
            bad=copy.deepcopy(final); bad['FUNCTIONS_INVENTORY'][k]['updateTime']='drift'
            with self.assertRaises(ValueError): self.i.verify_final(a['prepared'],bad,a['after'],self.payload,self.metadata)
        bad=copy.deepcopy(self.snapshot); bad['RUN_CENTRAL'][0]['metadata']['uid']='prior-run-drift'
        with self.assertRaises(ValueError): self.i.prepare(self.before,bad,self.payload,self.metadata)

    def test_every_body_input_is_frozen_no_broader_target_or_authority(self):
        p=self.prepare(); self.i.verify_before_patch(p,self.before,self.payload,self.metadata)
        for key in self.i.plan.corrected.SELECTED:
            bad=copy.deepcopy(self.before); bad[key]='changed'
            with self.assertRaises(ValueError): self.i.plan.prepare_request(m.NEXT,bad,self.payload,self.metadata)
        for key in ('name','buildConfig','serviceConfig','labels'):
            bad=copy.deepcopy(p); bad['request']['body'][key]='injected'
            with self.assertRaises(ValueError): self.i.verify_before_patch(bad,self.before,self.payload,self.metadata)
        with self.assertRaises(ValueError): self.i.prepare(self.before,self.snapshot,self.payload+b'bad',self.metadata)
        bad=copy.deepcopy(self.metadata); bad['generation']='1'
        with self.assertRaises(ValueError): self.i.prepare(self.before,self.snapshot,self.payload,bad)
        with self.assertRaises(ValueError): self.i.plan.prepare_request(m.FOURTH,self.before,self.payload,self.metadata)

    def test_actual_provider_stack_and_one_use_poll_budget(self):
        a=self.args(); check=m.postcheck(self.i).verify(**a)
        self.assertEqual(check['status'],'LOCAL_NEXT_TARGET_PROVIDER_LINKS_MATCH')
        self.assertFalse(check['independentImageAttestationVerified']); self.assertFalse(check['releaseReady'])
        Once=m.sequence(self.i)
        self.assertEqual(Once.run.__globals__['MAX_POLLS'],36)
        harness=types.SimpleNamespace(args=a,harness=types.SimpleNamespace(snapshot=self.snapshot))
        with patch.object(fixtures.fixtures.flow_fixture.m,'integration',self.i):
            io=fixtures.fixtures.flow_fixture.MemoryIO(harness)
        io.final_snapshot=copy.deepcopy(self.snapshot); io.final_snapshot['FUNCTIONS_INVENTORY'][4]=copy.deepcopy(a['after'])
        io.final_snapshot['RUN_CENTRAL'].append({'metadata':{'name':m.NEXT.lower()},'spec':{},'status':{}})
        runner=Once(); result=runner.run(io,self.payload,a['source_byte_receipt'])
        self.assertEqual(result['status'],'LOCAL_NEXT_DISABLED_FLOW_MATCH',result)
        self.assertEqual(io.events.count('patch'),1)
        self.assertEqual(runner.run(io,self.payload,a['source_byte_receipt'])['phase'],'ALREADY_USED')
        self.assertEqual(Once().run(io,self.payload,a['source_byte_receipt'])['phase'],'CLAIM')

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
                base='/v2/projects/pal-safety-hub-staging/locations/us-central1/services/relinkemployeeidentityv1'
                owner.assertIn(path,(base,base+':getIamPolicy?options.requestedPolicyVersion=3'))
                self.key='policy' if ':getIamPolicy' in path else 'run'
            def getresponse(self): self.status=status; return self
            def getheader(self,k,d): return d
            def read(self,cap):
                owner.response_reads+=1; value=copy.deepcopy(owner.saved[self.key])
                if drift==self.key: value['drift']=True
                return json.dumps(value).encode()
            def close(self): pass
        p=patch.object(m.http.client,'HTTPSConnection',Connection); p.start(); self.addCleanup(p.stop)
        return m.preserved_adapter(Original)()

    def test_exact_four_preservation_gets_before_and_after_no_mutations(self):
        io=self.transport(); self.assertEqual(io.snapshot(),{'fixed':'snapshot'})
        io.collected=True; self.assertEqual(io.snapshot(),{'fixed':'snapshot'})
        self.assertEqual((io.http,len(self.requests),len(self.retained)),(4,4,4))
        self.assertEqual([n for n,_ in self.retained],[f'http-{n:03}.json' for n in range(1,5)])
        self.assertEqual(self.requests[:2],self.requests[2:])

    def test_preservation_drift_redirect_order_and_budget_fail_without_retry(self):
        io=self.transport(drift='run')
        with self.assertRaisesRegex(ValueError,'RESUME_FOURTH_RESOURCE_DRIFT'): io.snapshot()
        self.assertEqual((len(self.requests),len(self.retained)),(1,1))
        io=self.transport(status=302)
        with self.assertRaises(ValueError): io.snapshot()
        self.assertEqual((len(self.requests),self.response_reads),(1,0))
        io=self.transport(); io.http=55
        with self.assertRaisesRegex(ValueError,'RESUME_HTTP_BUDGET'): io.snapshot()
        self.assertEqual(len(self.requests),1)
        io=self.transport()
        with self.assertRaises(ValueError): io.preserve_fourth()
        self.assertEqual(len(self.requests),0)

    def test_fourth_private_policy_drift_is_saved_then_terminal(self):
        io=self.transport(drift='policy')
        with self.assertRaisesRegex(ValueError,'RESUME_FOURTH_RESOURCE_DRIFT'): io.snapshot()
        self.assertEqual((len(self.requests),len(self.retained)),(2,2))
        self.assertEqual(self.retained[-1][0],'http-002.json')

    def test_saved_loader_hash_and_original_fifth_pin_before_credentials(self):
        core=load('resume_saved_core','tools/package8-next-preservation-read.py')
        receipt={'status':'LOCAL_NEXT_DISABLED_FLOW_MATCH','function':self.i4.identity(),'patchAttempts':1,
            'retryAllowed':False,'package8Complete':False,'releaseReady':False,
            'preservation':{'targetSelectedSha256':m.FOURTH_PIN,'sixOtherFunctionsPreserved':True},
            'checks':{'status':'LOCAL_NEXT_TARGET_PROVIDER_LINKS_MATCH'},'operation':self.a4['completed_operation']['name']}
        obs={'completedOperation':self.a4['completed_operation'],'observedAt':self.a4['completed'],
            'values':{k:self.a4[k] for k in ('after','run','policy','build','revision','managed_metadata')},'capturedBeforePostcheck':True}
        raw={'receipt.json':core.canonical(receipt),'readback-observations.json':core.canonical(obs),
            'cli-024.json':core.canonical(self.snapshot['FUNCTIONS_INVENTORY'])}
        fake=types.SimpleNamespace(directory=lambda p:None,read=lambda p,cap=core.CAP:raw[p.name],parse=core.parse)
        actual=load('resume_actual_prior','tools/package8-resume-disabled-contract.py').prior
        # Run the actual function with this module's patched, synthetic globals.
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
            raw['readback-observations.json']=original
            original=raw['readback-observations.json']; raw['readback-observations.json']=original+b' '
            with self.assertRaisesRegex(ValueError,'RESUME_SAVED_HASH'): actual()
            raw['readback-observations.json']=original
            inv=copy.deepcopy(self.snapshot['FUNCTIONS_INVENTORY']); inv[4]['labels']['injected']='bad'
            raw['cli-024.json']=core.canonical(inv)
            with self.assertRaisesRegex(ValueError,'RESUME_SAVED_TARGET'): actual()

if __name__=='__main__': unittest.main()
