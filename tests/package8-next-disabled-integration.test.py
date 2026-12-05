"""Actual pure integration with synthetic observations; no transport or SDK."""
import ast
import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module

m=load('next_integration','tools/package8-next-disabled-integration.py')
old=load('old_flow_fixture','tests/package8-sdk14-first-update-flow.test.py')
init=load('init_fixture','tests/package8-sdk14-runtime-initialization.test.py')
PAYLOAD=(ROOT/'output/package8-script-policy-3139c79/source.zip').read_bytes()


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.snapshot=old.snapshot(old.fixtures.case())
        self.snapshot.pop('sourceMetadata')
        values=[init.case(n)[0]['before'] for n in m.flow.context.NAMES]
        first=values[0]; first.update(state='ACTIVE')
        first['serviceConfig']=m.plan.corrected.init.desired_service(m.FIRST,m.plan.corrected.CONFIG)
        self.snapshot['FUNCTIONS_INVENTORY'][:7]=values
        self.snapshot['RUN_CENTRAL'].append({'metadata':{'name':m.FIRST.lower(),'uid':'first-uid'},'spec':{},'status':{}})
        self.before=copy.deepcopy(values[1])
        pins={n:m.flow.plan.digest(m.flow.context.function_record(f,n)[0])
              for n,f in zip(m.flow.context.NAMES[1:],values[1:],strict=True)}
        updates=((m.plan,'TARGET_PINS',pins),
                 (m,'FIRST_PIN',m.flow.plan.digest(m.flow.context.function_record(first,m.FIRST)[0])),
                 (m,'AUTHORITY_PINS',{k:m.flow.plan.digest(self.snapshot[k]) for k in m.AUTHORITY_PINS}),
                 (m,'RUNTIME_PIN',m.flow.plan.digest(m.flow.context.normalize('RUNTIME',self.snapshot['runtime'])[0])),
                 (m,'BASELINES',{k:(m.flow.context.normalize(k,self.snapshot[k])[2]['nonP8Count'],
                         m.flow.context.normalize(k,self.snapshot[k])[2]['nonP8Sha256']) for k in m.BASELINES}))
        for module,key,value in updates:
            p=patch.object(module,key,value); p.start(); self.addCleanup(p.stop)

    def prepare(self):
        return m.prepare(self.before,self.snapshot,PAYLOAD,dict(m.plan.SOURCE_METADATA))

    def final(self):
        prepared=self.prepare(); after=copy.deepcopy(self.before); after['state']='ACTIVE'
        after['serviceConfig']=m.plan.corrected.init.desired_service(m.NEXT,m.plan.corrected.CONFIG)
        snap=copy.deepcopy(self.snapshot); snap['FUNCTIONS_INVENTORY'][1]=copy.deepcopy(after)
        snap['RUN_CENTRAL'].append({'metadata':{'name':m.NEXT.lower()},'spec':{},'status':{}})
        return prepared,snap,after

    def verify(self,c): return m.verify_final(*c,PAYLOAD,dict(m.plan.SOURCE_METADATA))

    def operation(self):
        return {'name':m.flow.OP_PREFIX+'one-operation','done':True,
            'metadata':{'@type':'type.googleapis.com/google.cloud.functions.v2.OperationMetadata',
                'target':m.identity(),'verb':'update','apiVersion':'v2',
                'buildName':'projects/pal-safety-hub-staging/locations/us-central1/builds/one-build'},
            'response':{'@type':'type.googleapis.com/google.cloud.functions.v2.Function','name':m.identity()}}

    def test_preflight_and_final_preserve_successful_first_and_other_five_without_input_changes(self):
        prior=copy.deepcopy(self.snapshot); c=self.final(); originals=copy.deepcopy(c)
        result=self.verify(c)
        self.assertEqual(result['status'],'LOCAL_NEXT_TARGET_PROTECTED_MATCH')
        self.assertTrue(result['sixOtherFunctionsPreserved'])
        self.assertEqual(self.snapshot,prior); self.assertEqual(c,originals)
        for key in ('sourceToImageAttestationVerified','liveEvidenceVerified','deploymentAuthorized','nextFunctionAuthorized','releaseReady'):
            self.assertIs(result[key],False)
        self.assertEqual(m.verify_before_patch(c[0],self.before,PAYLOAD,dict(m.plan.SOURCE_METADATA))['buildAuthorized'],False)

    def test_first_and_all_other_target_metadata_drift_denied(self):
        for index in (0,2,3,4,5,6):
            for key in ('state','updateTime','labels','serviceConfig','buildConfig'):
                with self.subTest(index=index,key=key):
                    c=self.final(); c[1]['FUNCTIONS_INVENTORY'][index][key]='changed'
                    with self.assertRaises(ValueError): self.verify(c)

    def test_non_p8_and_first_run_drift_or_unexpected_service_denied(self):
        mutations=(lambda s:s['RUN_CENTRAL'][0]['spec'].update(drift=True),
            lambda s:s['RUN_CENTRAL'][-2]['metadata'].update(uid='changed'),
            lambda s:s['RUN_EAST'][0]['status'].update(drift=True),
            lambda s:s['FUNCTIONS_INVENTORY'][-1].update(state='FAILED'),
            lambda s:s['RUN_CENTRAL'].append({'metadata':{'name':m.flow.context.NAMES[2].lower()},'spec':{},'status':{}}),
            lambda s:s['RUN_CENTRAL'].pop(),
            lambda s:s['FUNCTIONS_INVENTORY'].append(copy.deepcopy(s['FUNCTIONS_INVENTORY'][1])))
        for mutate in mutations:
            c=self.final(); mutate(c[1])
            with self.assertRaises(ValueError): self.verify(c)

    def test_authority_key_role_repository_and_source_gate_remain_real(self):
        mutations=(lambda s:s['builderKeys'].append({'name':'unexpected'}),
            lambda s:s['runtimeKeys'].append({'name':'unexpected'}),
            lambda s:s['runtime'].update(disabled=True),
            lambda s:s['builderPolicy']['bindings'].append({'role':'roles/editor','members':['allUsers']}),
            lambda s:s['projectPolicy']['bindings'].append({'role':'roles/editor','members':['allUsers']}),
            lambda s:s['repository'].update(kmsKeyName='unexpected'),
            lambda s:s['managedBucket']['iamConfiguration'].update(uniformBucketLevelAccess={'enabled':False}),
            lambda s:s.update(sourceMetadata={'stale':'original upload'}))
        for mutate in mutations:
            c=self.final(); mutate(c[1])
            with self.assertRaises(ValueError): self.verify(c)
        with self.assertRaises(ValueError): m.prepare(self.before,self.snapshot,PAYLOAD+b'changed',dict(m.plan.SOURCE_METADATA))

    def test_request_final_target_and_prep_authority_tamper_denied(self):
        prepared=self.prepare()
        for mutate in (lambda p:p.update(buildAuthorized=True),lambda p:p.update(extra=True),
            lambda p:p['request']['body']['serviceConfig'].update(maxInstanceCount=9),
            lambda p:p['request'].update(target=m.FIRST),lambda p:p['request'].update(mask='name')):
            bad=copy.deepcopy(prepared); mutate(bad)
            with self.assertRaises(ValueError): m.verify_before_patch(bad,self.before,PAYLOAD,dict(m.plan.SOURCE_METADATA))
        changed=copy.deepcopy(self.before); changed['updateTime']='2026-10-21T12:00:00Z'
        with self.assertRaises(ValueError): m.verify_before_patch(prepared,changed,PAYLOAD,dict(m.plan.SOURCE_METADATA))
        c=self.final(); c[2]['serviceConfig']['environmentVariables']['PAL_EMPLOYEE_LINK_ACTIVATION_MODE']='enabled'
        with self.assertRaises(ValueError): self.verify(c)
        for target in (m.FIRST,m.flow.context.NAMES[2],'approveemployeelinkv1','production'):
            with self.assertRaises(ValueError): m.identity(target)

    def test_operation_is_next_target_only_and_historical_namespace_unchanged(self):
        original=m.flow.plan.FUNCTION; op=self.operation()
        self.assertEqual(m.operation(op)['build'],op['metadata']['buildName'])
        self.assertEqual(m.flow.plan.FUNCTION,original)
        for mutate in (lambda o:o['metadata'].update(target=original),lambda o:o['metadata'].update(verb='create'),
            lambda o:o['response'].update(name=original),lambda o:o.update(name='foreign'),
            lambda o:o.update(error={'code':3,'message':'sensitive'})):
            bad=copy.deepcopy(op); mutate(bad)
            with self.assertRaises(ValueError): m.operation(bad)

    def test_nested_read_paths_bind_completed_operation_before_future_gets(self):
        _,_,after=self.final(); op=self.operation()
        service='projects/pal-safety-hub-staging/locations/us-central1/services/'+m.NEXT.lower()
        after['serviceConfig']['service']=service; after['buildConfig']['build']=op['metadata']['buildName']
        run={'name':service,'latestReadyRevision':service+'/revisions/'+m.NEXT.lower()+'-00001-abc'}
        paths=m.readback_paths(after,run,op)
        self.assertEqual(len(paths),3); self.assertEqual(paths['build'][1],'/v1/'+op['metadata']['buildName'])
        for mutate in (lambda a,r,o:a['buildConfig'].update(build=o['metadata']['buildName']+'other'),
            lambda a,r,o:r.update(name=service+'other'),lambda a,r,o:r.update(latestReadyRevision='latest'),
            lambda a,r,o:r.update(latestReadyRevision=run['latestReadyRevision'].replace(m.NEXT.lower(),m.FIRST.lower())),
            lambda a,r,o:o['metadata'].pop('buildName'),lambda a,r,o:o.update(done=False)):
            a,r,o=copy.deepcopy((after,run,op)); mutate(a,r,o)
            with self.assertRaises(ValueError): m.readback_paths(a,r,o)

    def test_module_has_no_executor_transport_or_mutation_entrypoint(self):
        tree=ast.parse((ROOT/'tools/package8-next-disabled-integration.py').read_bytes())
        names={n.name for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
        self.assertFalse({'main','execute','run','patch','CloudIO','Once'} & names)
        for n in ast.walk(tree):
            if isinstance(n,ast.Import): self.assertFalse({'http','subprocess','requests','socket'} & {x.name.split('.')[0] for x in n.names})
        self.assertEqual(m.flow.plan.FIRST,m.FIRST)


if __name__=='__main__': unittest.main()
