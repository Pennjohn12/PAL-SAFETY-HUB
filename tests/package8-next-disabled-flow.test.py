"""One-shot sequence using actual validators and entirely synthetic IO."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

m=load('next_flow','tools/package8-next-disabled-flow.py')
fixtures=load('postcheck_cases','tests/package8-next-disabled-postcheck.test.py')


class MemoryIO:
    def __init__(self,harness):
        self.args=copy.deepcopy(harness.args); self.events=[]; self.records={}
        self.before_snapshot=copy.deepcopy(harness.harness.snapshot)
        self.final_snapshot=copy.deepcopy(self.before_snapshot)
        self.final_snapshot['FUNCTIONS_INVENTORY'][1]=copy.deepcopy(self.args['after'])
        self.final_snapshot['RUN_CENTRAL'].append({'metadata':{'name':m.integration.NEXT.lower()},'spec':{},'status':{}})
        self.clock=0; self.snapshot_count=0; self.target_count=0; self.source_count=0
        self.fault=None; self.changed_target=False; self.changed_source=0
        self.never_done=False; self.foreign_operation=False; self.patch_started=False

    def hit(self,label):
        self.events.append(label)
        if label==self.fault: raise RuntimeError('sensitive email/token/path')
    def monotonic(self): return self.clock
    def utc(self): return self.args['completed'] if self.patch_started else self.args['started']
    def sleep(self,seconds): self.hit('sleep'); self.clock+=seconds
    def save(self,name,value):
        self.hit('save:'+name)
        if name in self.records: raise FileExistsError('create-only')
        self.records[name]=copy.deepcopy(value)
    def claim(self,value): self.save('attempt.claim',value)
    def target_function(self):
        self.hit('target'); self.target_count+=1
        value=copy.deepcopy(self.args['prepared']['request']['before'])
        if self.changed_target and self.target_count==2: value['state']='ACTIVE'
        return value
    def snapshot(self):
        self.hit('snapshot'); self.snapshot_count+=1
        return copy.deepcopy(self.before_snapshot if self.snapshot_count==1 else self.final_snapshot)
    def source_metadata(self):
        self.hit('source'); self.source_count+=1; value=copy.deepcopy(self.args['source_metadata'])
        if self.source_count==self.changed_source: value['generation']='1'
        return value
    def patch(self,body,mask):
        self.patch_started=True; self.hit('patch')
        assert body==self.args['prepared']['request']['body'] and mask==self.args['prepared']['request']['mask']
        op=copy.deepcopy(self.args['completed_operation']); op['done']=False; op.pop('response')
        return op
    def poll(self,name):
        self.hit('poll'); assert name==self.args['completed_operation']['name']
        value=copy.deepcopy(self.args['completed_operation'])
        if self.never_done: value['done']=False; value.pop('response')
        if self.foreign_operation: value['name']+='foreign'
        return value
    def collect(self,op):
        self.hit('collect'); assert op==self.args['completed_operation']
        return {k:copy.deepcopy(self.args[k]) for k in ('after','run','policy','build','managed_metadata','revision')}


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.harness=fixtures.PostcheckTests('test_actual_postcheck_accepts_only_limited_provider_link_credit')
        self.harness.setUp(); self.addCleanup(self.harness.doCleanups)
        for key,value in (('integration',self.harness.integration),('postcheck',fixtures.m)):
            p=patch.object(m,key,value); p.start(); self.addCleanup(p.stop)
    def run_case(self,io,runner=None):
        return (runner or m.Once()).run(io,self.harness.args['payload'],self.harness.args['source_byte_receipt'])

    def test_complete_actual_flow_with_one_patch_bound_readback_and_final_preservation(self):
        io=MemoryIO(self.harness); result=self.run_case(io)
        self.assertEqual(result['status'],'LOCAL_NEXT_DISABLED_FLOW_MATCH',result)
        self.assertEqual((io.events.count('patch'),io.events.count('poll'),io.snapshot_count),(1,1,2))
        self.assertLess(io.events.index('save:attempt.claim'),io.events.index('target'))
        self.assertLess(io.events.index('save:patch-attempt.json'),io.events.index('patch'))
        self.assertTrue(result['preservation']['sixOtherFunctionsPreserved'])
        self.assertEqual(io.records['preflight.json']['request']['before']['state'],'FAILED')
        for key in ('retryAllowed','liveEvidenceVerified','sourceReuseAuthorized','buildAuthorized',
                    'deploymentAuthorized','nextFunctionAuthorized','package8Complete','releaseReady'):
            self.assertIs(result[key],False)

    def test_stage_faults_stop_before_or_after_at_most_one_patch_and_suppress_sensitive_errors(self):
        faults=('save:attempt.claim','target','snapshot','source','save:preflight.json','save:patch-attempt.json',
                'patch','save:operation-000.json','sleep','poll','collect','save:receipt.json')
        for fault in faults:
            io=MemoryIO(self.harness); io.fault=fault; result=self.run_case(io)
            self.assertEqual(result['status'],'STOP',(fault,result))
            self.assertLessEqual(io.events.count('patch'),1)
            self.assertNotIn('sensitive',json.dumps(result))
            self.assertNotIn('token/path',json.dumps(io.records))
            if fault in faults[:6]: self.assertNotIn('patch',io.events)

    def test_same_instance_and_durable_claim_block_second_attempt(self):
        io=MemoryIO(self.harness); runner=m.Once()
        self.assertEqual(self.run_case(io,runner)['status'],'LOCAL_NEXT_DISABLED_FLOW_MATCH')
        count=len(io.events)
        self.assertEqual(self.run_case(io,runner)['phase'],'ALREADY_USED'); self.assertEqual(len(io.events),count)
        self.assertEqual(self.run_case(io)['phase'],'CLAIM'); self.assertEqual(io.events.count('patch'),1)

    def test_final_target_and_source_drift_never_patch(self):
        for kind in ('target','source'):
            io=MemoryIO(self.harness)
            if kind=='target': io.changed_target=True
            else: io.changed_source=2
            result=self.run_case(io)
            self.assertEqual(result['phase'],'FINAL_TARGET_SOURCE'); self.assertNotIn('patch',io.events)

    def test_postcheck_and_final_preservation_failures_never_issue_another_patch(self):
        for kind in ('postcheck','inventory','source'):
            io=MemoryIO(self.harness)
            if kind=='postcheck': io.args['policy']['bindings']=[{'role':'roles/run.invoker','members':['allUsers']}]
            elif kind=='inventory': io.final_snapshot['RUN_CENTRAL'][0]['spec']['drift']=True
            else: io.changed_source=3
            result=self.run_case(io)
            self.assertEqual(result['status'],'STOP'); self.assertEqual(io.events.count('patch'),1)
            self.assertEqual(result['phase'],'POSTCHECK' if kind=='postcheck' else 'PRESERVATION')
            self.assertNotIn('receipt.json',io.records)

    def test_poll_limit_and_foreign_operation_fail_closed_without_retry(self):
        io=MemoryIO(self.harness); io.never_done=True
        result=self.run_case(io)
        self.assertEqual(result['status'],'STOP'); self.assertEqual(io.events.count('poll'),40)
        self.assertEqual(io.events.count('patch'),1)
        io=MemoryIO(self.harness); io.foreign_operation=True
        self.assertEqual(self.run_case(io)['phase'],'POLL'); self.assertEqual(io.events.count('patch'),1)

    def test_prior_byte_receipt_must_match_before_patch(self):
        io=MemoryIO(self.harness); receipt=copy.deepcopy(self.harness.args['source_byte_receipt'])
        receipt['candidateArchiveSha256Verified']=False
        result=m.Once().run(io,self.harness.args['payload'],receipt)
        self.assertEqual(result['phase'],'PREFLIGHT'); self.assertNotIn('patch',io.events)


if __name__=='__main__': unittest.main()
