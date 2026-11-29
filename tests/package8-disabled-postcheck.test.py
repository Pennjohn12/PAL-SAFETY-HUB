import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('postcheck', Path(__file__).resolve().parents[1] / 'tools/package8-disabled-postcheck.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


def fixture(name):
    service = f'projects/{m.PROJECT}/locations/{m.REGION}/services/{name.lower()}'
    revision = f'projects/{m.PROJECT}/locations/{m.REGION}/revisions/{name.lower()}-00001-abc'
    env = {'PAL_EMPLOYEE_LINK_ACTIVATION_MODE':'disabled', 'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT':m.RUNTIME}
    function = {'name':f'projects/{m.PROJECT}/locations/{m.REGION}/functions/{name}',
                'state':'ACTIVE', 'environment':'GEN_2', 'labels':{'deployment-codebase':'employee-link-v1'},
                'createTime':'2026-09-12T12:01:00Z', 'updateTime':'2026-09-12T12:03:00Z',
                'buildConfig':{'runtime':'nodejs22','entryPoint':name,'serviceAccount':f'projects/{m.PROJECT}/serviceAccounts/{m.BUILD_WORKER}','build':f'projects/{m.PROJECT}/locations/{m.REGION}/builds/synthetic',
                               'source':{'storageSource':{'bucket':'synthetic','object':'source','generation':'1'}}},
                'serviceConfig':{'service':service,'serviceAccountEmail':m.RUNTIME,'availableMemory':'256Mi','availableCpu':'1',
                                 'timeoutSeconds':30,'maxInstanceCount':1,'maxInstanceRequestConcurrency':1,'environmentVariables':env}}
    run = {'name':service,'uid':'00000000-0000-4000-8000-000000000001','generation':'1','observedGeneration':'1',
           'createTime':'2026-09-12T12:02:00Z','updateTime':'2026-09-12T12:03:00Z',
           'terminalCondition':{'state':'CONDITION_SUCCEEDED'},'latestReadyRevision':revision,'latestCreatedRevision':revision,
           'trafficStatuses':[{'revision':revision,'percent':100}],
           'template':{'serviceAccount':m.RUNTIME,'timeout':'30s','maxInstanceRequestConcurrency':1,'scaling':{'maxInstanceCount':1},
                       'containers':[{'resources':{'limits':{'cpu':'1','memory':'256Mi'}},'env':[{'name':k,'value':v} for k,v in env.items()]}]}}
    return function, run


class Tests(unittest.TestCase):
    def test_all_seven_and_creation_receipt(self):
        for name in m.NAMES:
            function,run=fixture(name)
            m.verify_function(name,function);m.verify_run(name,run,function)
            receipt=m.creation_identity(name,function,run,'2026-09-12T12:00:00Z','2026-09-12T12:04:00Z')
            self.assertEqual(receipt['shortName'],name)
            self.assertEqual(receipt['runUid'],run['uid'])
            self.assertEqual(receipt['buildServiceAccount'],m.BUILD_WORKER)

    def test_accepted_builder_resource_forms_only(self):
        for project in (m.PROJECT,m.NUMBER):
            function,run=fixture(m.NAMES[0]);function['buildConfig']['serviceAccount']=f'projects/{project}/serviceAccounts/{m.BUILD_WORKER}'
            m.verify_run(m.NAMES[0],run,function)
        for value in (None,'',m.BUILD_WORKER,'projects/-/serviceAccounts/'+m.BUILD_WORKER,
                      'projects/production/serviceAccounts/'+m.BUILD_WORKER,
                      f'projects/{m.PROJECT}/serviceAccounts/unapproved-builder@pal-safety-hub-staging.iam.gserviceaccount.com'):
            function,run=fixture(m.NAMES[0]);function['buildConfig']['serviceAccount']=value
            with self.subTest(value=value),self.assertRaises(ValueError):m.verify_run(m.NAMES[0],run,function)

    def test_function_expansions_rejected(self):
        for key,value in [('availableMemory','512Mi'),('availableCpu','2'),('timeoutSeconds',60),('maxInstanceCount',2),
                          ('maxInstanceRequestConcurrency',80),('minInstanceCount',1),('serviceAccountEmail','other')]:
            function,run=fixture(m.NAMES[0]);function['serviceConfig'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):m.verify_run(m.NAMES[0],run,function)

    def test_activation_cannot_be_hidden_by_function_config(self):
        function,run=fixture(m.NAMES[0])
        run['template']['containers'][0]['env'][0]['value']='enabled'
        with self.assertRaises(ValueError):m.verify_run(m.NAMES[0],run,function)

    def test_live_run_drift_and_iam_bypass_rejected(self):
        for key,value in [('observedGeneration','2'),('reconciling',True),('invokerIamDisabled',True),('latestCreatedRevision','other'),('trafficStatuses',[])]:
            function,run=fixture(m.NAMES[0]);run[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):m.verify_run(m.NAMES[0],run,function)
        function,run=fixture(m.NAMES[0]);run['template']['scaling']['maxInstanceCount']=2
        with self.assertRaises(ValueError):m.verify_run(m.NAMES[0],run,function)

    def test_invoker_scope_and_conditions(self):
        baseline={'bindings':[{'role':'roles/run.invoker','members':['allUsers']}]}
        m.verify_invoker(baseline)
        for changed in ({'bindings':[]}, {'bindings':baseline['bindings']*2},
                        {'bindings':[{'role':'roles/owner','members':['allUsers']}]},
                        {'bindings':[dict(baseline['bindings'][0],condition={'expression':'true'})]}):
            with self.assertRaises(ValueError):m.verify_invoker(changed)

    def test_probe_requires_application_unauthenticated(self):
        m.verify_anonymous(401,{'error':{'status':'UNAUTHENTICATED'}})
        for status,body in [(200,{'result':{}}),(403,{'error':{'status':'PERMISSION_DENIED'}}),(401,{'error':{'status':'INTERNAL'}}),(401,{'result':{},'error':{'status':'UNAUTHENTICATED'}})]:
            with self.assertRaises(ValueError):m.verify_anonymous(status,body)

    def test_prior_resource_not_a_creation_receipt(self):
        function,run=fixture(m.NAMES[0]);run['createTime']='2026-09-11T12:00:00Z'
        with self.assertRaises(ValueError):m.creation_identity(m.NAMES[0],function,run,'2026-09-12T12:00:00Z','2026-09-12T12:04:00Z')


if __name__=='__main__':unittest.main()
