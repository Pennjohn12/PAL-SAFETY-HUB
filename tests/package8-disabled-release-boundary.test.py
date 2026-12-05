import copy
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('release',Path(__file__).resolve().parents[1]/'tools/package8-disabled-release-boundary.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def setUp(self):
        self.pre={'project':m.PROJECT,'region':m.REGION,'sourceArchiveSha256':m.SOURCE_SHA,'p8Functions':[],'p8RunServices':[],'protectedBaselinesMatch':True,'readinessPassed':True,'billingDisposition':'fresh-reviewed-project-costs','observedAt':'2026-09-12T12:00:00Z'}
        item={'shortName':m.NAMES[0],'name':m.function_name(m.NAMES[0]),'updateTime':'2026-09-12T12:01:50Z','build':'projects/pal-safety-hub-staging/locations/us-central1/builds/synthetic','createTime':'2026-09-12T12:01:30Z','source':{'storageSource':{'bucket':'synthetic','object':'source','generation':'1'}}}
        item.update({'runName':f'projects/{m.PROJECT}/locations/{m.REGION}/services/{m.NAMES[0].lower()}','runUid':'synthetic-run-uid','runCreateTime':'2026-09-12T12:01:40Z','runGeneration':'1'})
        self.runs=[{'name':item['runName'],'uid':item['runUid'],'createTime':item['runCreateTime'],'generation':'1'}]
        self.receipt={'project':m.PROJECT,'sourceArchiveSha256':m.SOURCE_SHA,'startedAt':'2026-09-12T12:01:00Z','completedAt':'2026-09-12T12:02:00Z','created':[item]}
        self.current=[{'name':item['name'],'updateTime':item['updateTime'],'createTime':item['createTime'],'buildConfig':{'source':item['source'],'build':item['build']},'serviceConfig':{'service':item['runName'],'serviceAccountEmail':m.RUNTIME,'environmentVariables':{'PAL_EMPLOYEE_LINK_ACTIVATION_MODE':'disabled'}}}]
        item['buildServiceAccount']=m.BUILD_WORKER
        self.current[0]['buildConfig']['serviceAccount']=f'projects/{m.PROJECT}/serviceAccounts/{m.BUILD_WORKER}'
    def test_scoped_deploy_and_proven_new_rollback(self):
        deploy=m.deployment_command(self.pre)
        self.assertIn('functions:employee-link-v1',deploy)
        self.assertNotIn('--force',deploy)
        self.assertEqual(m.rollback_commands(self.pre,self.receipt,self.current,self.runs),[[m.GCLOUD,'functions','delete',m.NAMES[0],'--gen2','--region=us-central1','--project=pal-safety-hub-staging','--quiet']])
    def test_closed_gates(self):
        for field,value in [('project','production'),('p8Functions',['exists']),('p8RunServices',['exists']),('billingDisposition','unknown'),('readinessPassed',False),('protectedBaselinesMatch',False)]:
            before=copy.deepcopy(self.pre);before[field]=value
            with self.assertRaises(ValueError):m.deployment_command(before)
    def test_replaced_or_activated_resources_cannot_be_deleted(self):
        for change in ('update','time','runtime','activation','source'):
            live=copy.deepcopy(self.current)
            if change=='update':live[0]['updateTime']='2026-09-12T12:03:00Z'
            if change=='time':live[0]['createTime']='2026-09-01T12:00:00Z'
            if change=='runtime':live[0]['serviceConfig']['serviceAccountEmail']='other'
            if change=='activation':live[0]['serviceConfig']['environmentVariables']['PAL_EMPLOYEE_LINK_ACTIVATION_MODE']='enabled'
            if change=='source':live[0]['buildConfig']['source']={}
            with self.assertRaises(ValueError):m.rollback_commands(self.pre,self.receipt,live,self.runs)
    def test_protected_function_or_duplicate_receipt_rejected(self):
        for name in ('assignUserRoleV1','scanCompanyVehicleDocumentsV1','*'):
            receipt=copy.deepcopy(self.receipt);receipt['created'][0]['shortName']=name
            with self.assertRaises(ValueError):m.rollback_commands(self.pre,receipt,self.current,self.runs)
        receipt=copy.deepcopy(self.receipt);receipt['created']*=2
        with self.assertRaises(ValueError):m.rollback_commands(self.pre,receipt,self.current*2,self.runs)

    def test_replaced_run_and_changed_build_rejected(self):
        for field,value in [('uid','replacement'),('generation','2'),('createTime','2026-09-01T12:01:40Z'),('name','projects/production/locations/us-central1/services/other')]:
            runs=copy.deepcopy(self.runs);runs[0][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):
                m.rollback_commands(self.pre,self.receipt,self.current,runs)
        live=copy.deepcopy(self.current);live[0]['buildConfig']['build']='replacement'
        with self.assertRaises(ValueError):m.rollback_commands(self.pre,self.receipt,live,self.runs)

    def test_changed_or_absent_build_worker_rejects_rollback(self):
        for value in (None,'',m.BUILD_WORKER,'projects/production/serviceAccounts/'+m.BUILD_WORKER,
                      f'projects/{m.PROJECT}/serviceAccounts/unapproved-builder@pal-safety-hub-staging.iam.gserviceaccount.com'):
            live=copy.deepcopy(self.current);live[0]['buildConfig']['serviceAccount']=value
            with self.subTest(value=value),self.assertRaises(ValueError):m.rollback_commands(self.pre,self.receipt,live,self.runs)
        receipt=copy.deepcopy(self.receipt);receipt['created'][0]['buildServiceAccount']='other'
        with self.assertRaises(ValueError):m.rollback_commands(self.pre,receipt,self.current,self.runs)

if __name__=='__main__':unittest.main()
