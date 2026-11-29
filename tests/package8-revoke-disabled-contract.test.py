"""New third-target cases against actual pure validators; synthetic data only."""
import copy
import importlib.util
import json
import types
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


m=load('revoke_contract','tools/package8-revoke-disabled-contract.py')
fixtures=load('revoke_integration_fixtures','tests/package8-next-disabled-integration.test.py')
provider=load('revoke_provider_fixtures','tests/package8-next-disabled-postcheck.test.py')
flow_fixture=load('revoke_flow_fixtures','tests/package8-next-disabled-flow.test.py')


class RevokeTests(unittest.TestCase):
    def setUp(self):
        self.h=fixtures.IntegrationTests('test_module_has_no_executor_transport_or_mutation_entrypoint')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.i=m.integration(); i=self.i
        self.snapshot=copy.deepcopy(self.h.snapshot)
        approve=self.snapshot['FUNCTIONS_INVENTORY'][1]
        approve['state']='ACTIVE'
        approve['serviceConfig']=i.plan.corrected.init.desired_service('approveEmployeeLinkV1',i.plan.corrected.CONFIG)
        self.snapshot['RUN_CENTRAL'].append({'metadata':{'name':'approveemployeelinkv1','uid':'second'},'spec':{},'status':{}})
        i.COMPLETED_PINS={n:i.flow.plan.digest(i.flow.context.function_record(self.snapshot['FUNCTIONS_INVENTORY'][k],n)[0])
                          for k,n in enumerate(m.COMPLETED_PINS)}
        i.AUTHORITY_PINS=copy.deepcopy(fixtures.m.AUTHORITY_PINS)
        i.RUNTIME_PIN=fixtures.m.RUNTIME_PIN; i.BASELINES=copy.deepcopy(fixtures.m.BASELINES)
        i.plan.TARGET_PINS={n:i.flow.plan.digest(i.flow.context.function_record(f,n)[0])
                           for n,f in zip(i.flow.context.NAMES[1:],self.snapshot['FUNCTIONS_INVENTORY'][1:7],strict=True)}
        self.before=copy.deepcopy(self.snapshot['FUNCTIONS_INVENTORY'][2])

    def prepare(self):
        return self.i.prepare(self.before,self.snapshot,fixtures.PAYLOAD,dict(self.i.plan.SOURCE_METADATA))

    def final(self):
        p=self.prepare(); s=copy.deepcopy(self.snapshot); after=copy.deepcopy(self.before)
        after['state']='ACTIVE'
        after['serviceConfig']=self.i.plan.corrected.init.desired_service(m.NEXT,self.i.plan.corrected.CONFIG)
        s['FUNCTIONS_INVENTORY'][2]=copy.deepcopy(after)
        s['RUN_CENTRAL'].append({'metadata':{'name':m.NEXT.lower()},'spec':{},'status':{}})
        return p,s,after

    def verify(self,c):
        return self.i.verify_final(*c,fixtures.PAYLOAD,dict(self.i.plan.SOURCE_METADATA))

    def test_exact_next_target_and_two_completed_pins_without_historical_mutation(self):
        self.assertEqual(m.NEXT,'revokeEmployeeLinkV1')
        self.assertEqual(m.COMPLETED_PINS['approveEmployeeLinkV1'],
                         '543ae3f3ec899d7f5341e9a6e7da494463335988f5133db5e00c382b1e021d4b')
        prior=copy.deepcopy(self.snapshot); c=self.final(); result=self.verify(c)
        self.assertTrue(result['sixOtherFunctionsPreserved'])
        self.assertFalse(result['releaseReady']); self.assertFalse(result['nextFunctionAuthorized'])
        self.assertEqual(prior,self.snapshot)
        self.assertEqual(fixtures.m.identity().rsplit('/',1)[-1],'approveEmployeeLinkV1')
        self.assertEqual(self.i.identity().rsplit('/',1)[-1],m.NEXT)
        for wrong in ('approveEmployeeLinkV1','createEmployeeLinkPendingV1','relinkEmployeeIdentityV1','revokeemployeelinkv1'):
            with self.assertRaises(ValueError): self.i.identity(wrong)

    def test_both_completed_targets_and_four_untouched_functions_are_protected(self):
        for index in (0,1,3,4,5,6):
            for key in ('state','updateTime','labels','serviceConfig','buildConfig'):
                with self.subTest(index=index,key=key):
                    c=self.final(); c[1]['FUNCTIONS_INVENTORY'][index][key]='changed'
                    with self.assertRaises(ValueError): self.verify(c)
        for index in (-3,-2):
            c=self.final(); c[1]['RUN_CENTRAL'][index]['metadata']['uid']='changed'
            with self.assertRaises(ValueError): self.verify(c)

    def test_target_source_service_authority_and_inventory_denials(self):
        for mutate in (
            lambda c:c[1]['RUN_CENTRAL'].pop(),
            lambda c:c[1]['RUN_CENTRAL'].append({'metadata':{'name':'relinkemployeeidentityv1'},'spec':{},'status':{}}),
            lambda c:c[1]['FUNCTIONS_INVENTORY'].append(copy.deepcopy(c[2])),
            lambda c:c[1]['projectPolicy']['bindings'].append({'role':'roles/editor','members':['allUsers']}),
            lambda c:c[1]['runtimeKeys'].append({'name':'new-key'}),
            lambda c:c[2]['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled')):
            c=self.final(); mutate(c)
            with self.assertRaises(ValueError): self.verify(c)
        p=self.prepare(); wrong=copy.deepcopy(self.before); wrong['updateTime']='changed'
        with self.assertRaises(ValueError): self.i.verify_before_patch(p,wrong,fixtures.PAYLOAD,dict(self.i.plan.SOURCE_METADATA))
        with self.assertRaises(ValueError): self.i.prepare(self.before,self.snapshot,fixtures.PAYLOAD+b'wrong',dict(self.i.plan.SOURCE_METADATA))

    def provider_args(self):
        # These are generated SYNTHETIC fixture objects, never saved/live API data.
        h=provider.PostcheckTests('test_actual_postcheck_accepts_only_limited_provider_link_credit')
        h.setUp(); self.addCleanup(h.doCleanups)
        args=json.loads(json.dumps({k:v for k,v in h.args.items() if k!='payload'})
                        .replace('approveEmployeeLinkV1',m.NEXT)
                        .replace('approveemployeelinkv1',m.NEXT.lower())
                        .replace('approve_employee_link_v1','revoke_employee_link_v1'))
        args['payload']=fixtures.PAYLOAD; args['prepared']=self.prepare()
        args['after']['createTime']=self.before['createTime']
        args['after']['labels']=copy.deepcopy(args['prepared']['request']['body']['labels'])
        args['after']['serviceConfig'].update(copy.deepcopy(args['prepared']['request']['body']['serviceConfig']))
        args['build']['results']['buildStepResults']={'build':{'results':{'status':'ok'}}}
        return args

    def test_actual_provider_verifier_uses_revoke_and_corrected_nested_results(self):
        args=self.provider_args(); original=copy.deepcopy(args); checker=m.postcheck(self.i)
        result=checker.verify(**args)
        self.assertEqual(result['status'],'LOCAL_NEXT_TARGET_PROVIDER_LINKS_MATCH')
        for key in ('sourceToImageAttestationVerified','signedAttestationVerified','independentImageAttestationVerified',
                    'buildAuthorized','package8Complete','releaseReady'):
            self.assertIs(result[key],False,key)
        self.assertEqual(args,original)
        for mutate in (
            lambda c:c['completed_operation']['metadata'].update(target=self.i.FIRST),
            lambda c:c['completed_operation']['metadata'].update(buildName=c['build']['name']+'wrong'),
            lambda c:c['build']['results'].update(buildStepResults={'build':'old-flat-shape'}),
            lambda c:c['build']['results'].update(images=[]),
            lambda c:c['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]),
            lambda c:c['revision']['containers'][0].update(image=c['revision']['containers'][0]['image'].replace('revoke_employee','approve_employee')),
            lambda c:c['after']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled')):
            bad=copy.deepcopy(args); mutate(bad)
            with self.assertRaises(ValueError): checker.verify(**bad)

    def test_dependency_tampering_rejected(self):
        with self.assertRaisesRegex(ValueError,'REVOKE_CONTRACT_PIN'):
            m.pinned('package8-next-disabled-integration.py','0'*64)
        wrong=types.ModuleType('wrong'); wrong.NEXT='approveEmployeeLinkV1'
        with self.assertRaises(ValueError): m.postcheck(wrong)

    def io(self,args):
        harness=types.SimpleNamespace(args=args,harness=types.SimpleNamespace(snapshot=self.snapshot))
        with patch.object(flow_fixture.m,'integration',self.i):
            io=flow_fixture.MemoryIO(harness)
        io.final_snapshot['FUNCTIONS_INVENTORY'][1]=copy.deepcopy(self.snapshot['FUNCTIONS_INVENTORY'][1])
        io.final_snapshot['FUNCTIONS_INVENTORY'][2]=copy.deepcopy(args['after'])
        return io

    def test_actual_sequence_one_patch_two_preserved_targets_and_no_replay(self):
        args=self.provider_args(); io=self.io(args); Once=m.sequence(self.i); runner=Once()
        result=runner.run(io,args['payload'],args['source_byte_receipt'])
        self.assertEqual(result['status'],'LOCAL_NEXT_DISABLED_FLOW_MATCH',result)
        self.assertEqual(result['function'],self.i.identity())
        self.assertEqual((io.events.count('patch'),io.events.count('poll'),io.snapshot_count),(1,1,2))
        self.assertLess(io.events.index('save:attempt.claim'),io.events.index('target'))
        self.assertLess(io.events.index('save:patch-attempt.json'),io.events.index('patch'))
        self.assertFalse(result['releaseReady']); self.assertFalse(result['buildAuthorized'])
        events=len(io.events)
        self.assertEqual(runner.run(io,args['payload'],args['source_byte_receipt'])['phase'],'ALREADY_USED')
        self.assertEqual(events,len(io.events))
        self.assertEqual(Once().run(io,args['payload'],args['source_byte_receipt'])['phase'],'CLAIM')
        self.assertEqual(io.events.count('patch'),1)

    def test_sequence_stage_faults_drift_and_poll_bound_never_retry(self):
        args=self.provider_args(); Once=m.sequence(self.i)
        for fault in ('save:attempt.claim','target','snapshot','source','save:preflight.json',
                      'save:patch-attempt.json','patch','save:operation-000.json','sleep','poll','collect','save:receipt.json'):
            io=self.io(args); io.fault=fault
            result=Once().run(io,args['payload'],args['source_byte_receipt'])
            self.assertEqual(result['status'],'STOP',(fault,result))
            self.assertLessEqual(io.events.count('patch'),1)
            self.assertNotIn('sensitive',json.dumps(result)); self.assertFalse(result['releaseReady'])
        for kind in ('target','source','completed','policy','poll-limit'):
            io=self.io(args)
            if kind=='target': io.changed_target=True
            elif kind=='source': io.changed_source=2
            elif kind=='completed': io.final_snapshot['FUNCTIONS_INVENTORY'][1]['updateTime']='changed'
            elif kind=='policy': io.args['policy']['bindings']=[{'role':'roles/run.invoker','members':['allUsers']}]
            else: io.never_done=True
            result=Once().run(io,args['payload'],args['source_byte_receipt'])
            self.assertEqual(result['status'],'STOP',(kind,result))
            self.assertLessEqual(io.events.count('patch'),1)
            if kind in ('target','source'): self.assertNotIn('patch',io.events)
            if kind=='poll-limit': self.assertEqual(io.events.count('poll'),40)


if __name__=='__main__': unittest.main()
