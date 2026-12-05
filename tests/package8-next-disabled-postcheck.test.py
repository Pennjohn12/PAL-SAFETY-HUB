"""Synthetic provider objects exercise actual private validators; offline only."""
import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import importlib.util

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

m=load('next_postcheck','tools/package8-next-disabled-postcheck.py')
fixtures=load('next_preflight_cases','tests/package8-next-disabled-integration.test.py')


class PostcheckTests(unittest.TestCase):
    def setUp(self):
        self.harness=fixtures.IntegrationTests('test_module_has_no_executor_transport_or_mutation_entrypoint')
        self.harness.setUp(); self.addCleanup(self.harness.doCleanups)
        self.integration=fixtures.m
        p=patch.object(m,'pinned',side_effect=lambda name,sha:self.integration
            if name=='package8-next-disabled-integration.py' else original(name,sha))
        original=m.pinned; self.real_pinned=original; p.start(); self.addCleanup(p.stop)
        i=self.integration
        prepared=self.harness.prepare()
        c=fixtures.old.fixtures.case()
        c.pop('request')
        c=json.loads(json.dumps(c).replace(i.FIRST,i.NEXT).replace(i.FIRST.lower(),i.NEXT.lower()))
        after=c['after']; after['createTime']=prepared['request']['before']['createTime']
        after['labels']=copy.deepcopy(prepared['request']['body']['labels'])
        after['serviceConfig'].update(copy.deepcopy(prepared['request']['body']['serviceConfig']))
        c['run']['template']['containers'][0]['env']=[{'name':k,'value':v}
            for k,v in after['serviceConfig']['environmentVariables'].items()]
        c['build'].pop('source'); c['build']['sourceProvenance']={}
        c['build']['results']={'buildStepImages':['builder'], 'buildStepOutputs':[''],
                              'buildStepResults':{'build':''}}
        image='us-central1-docker.pkg.dev/pal-safety-hub-staging/pal-p8-build-artifacts/pal--safety--hub--staging__us--central1__approve_employee_link_v1'
        c['revision']['containers'][0]['image']=image+'@sha256:'+'a'*64
        c['run']['template']['containers'][0]['image']=image+':version_1'
        c['managed_metadata'].update(size='154004',md5Hash=i.plan.SOURCE_METADATA['md5Hash'])
        operation=self.harness.operation(); operation['metadata']['buildName']=c['build']['name']
        receipt=json.loads((ROOT/'PAL_CONTROL/PACKAGE_8_MANAGED_SOURCE_BYTES_RESULT_2026_10_21.json').read_text())['record']
        self.args=dict(prepared=prepared,payload=fixtures.PAYLOAD,source_metadata=dict(i.plan.SOURCE_METADATA),source_byte_receipt=receipt,
                       completed_operation=operation,**c)

    def test_actual_postcheck_accepts_only_limited_provider_link_credit(self):
        before=copy.deepcopy(self.args); result=m.verify(**self.args)
        self.assertEqual(result['status'],'LOCAL_NEXT_TARGET_PROVIDER_LINKS_MATCH')
        self.assertEqual(result['imageAuthority'],'GOOGLE_FUNCTION_BUILD_SERVICE_REVISION_LINKS')
        self.assertTrue(result['providerObservedImmutableImageBound'])
        self.assertFalse(result['reviewedIndependentImagePinMatched'])
        for key in ('independentImageAttestationVerified','sourceToImageAttestationVerified','signedAttestationVerified',
                    'buildExportedOutputImageVerified','liveEvidenceVerified','freshArchiveDownloadVerified',
                    'sourceReuseAuthorized','buildAuthorized','nextFunctionAuthorized','package8Complete','releaseReady'):
            self.assertIs(result[key],False,key)
        self.assertEqual(before,self.args)
        self.assertEqual(self.integration.flow.plan.FIRST,self.integration.FIRST)

    def test_operation_function_build_and_ready_revision_cannot_drift(self):
        mutations=(lambda c:c['completed_operation']['metadata'].update(target=c['after']['name']+'other'),
            lambda c:c['completed_operation']['metadata'].update(buildName=c['build']['name']+'other'),
            lambda c:c['build'].update(name=c['build']['name']+'other'),
            lambda c:c['revision'].update(name=c['revision']['name']+'other'),
            lambda c:c['after']['serviceConfig'].update(revision='foreign'),
            lambda c:c['run'].update(latestCreatedRevision='foreign'),
            lambda c:c['run']['trafficStatuses'][0].update(percent=99),
            lambda c:c['revision'].update(service='foreign'))
        for mutate in mutations:
            c=copy.deepcopy(self.args); mutate(c)
            with self.assertRaises(ValueError): m.verify(**c)

    def test_source_identity_checksum_native_shape_and_timing_remain_strict(self):
        mutations=(lambda c:c['managed_metadata'].update(md5Hash='wrong'),
            lambda c:c['managed_metadata'].update(generation='1'),
            lambda c:c['after']['buildConfig']['sourceProvenance']['resolvedStorageSource'].update(object='foreign'),
            lambda c:c['build'].update(sourceProvenance=None),lambda c:c['build'].update(source={}),
            lambda c:c['build'].update(status='FAILURE'),lambda c:c['build'].update(serviceAccount='foreign'),
            lambda c:c['build'].update(finishTime='2026-10-21T23:00:00Z'),
            lambda c:c['managed_metadata'].update(timeCreated='2020-01-01T00:00:00Z'))
        for mutate in mutations:
            c=copy.deepcopy(self.args); mutate(c)
            with self.assertRaises(ValueError): m.verify(**c)

    def test_disabled_runtime_private_iam_scaling_and_no_secret_mount_guards(self):
        mutations=(lambda c:c['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]),
            lambda c:c['after']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
            lambda c:c['revision']['scaling'].update(maxInstanceCount=2),
            lambda c:c['run']['template']['containers'][0]['env'].append({'name':'EXTRA','value':'sensitive'}),
            lambda c:c['revision'].update(volumes=[{'name':'mount'}]),
            lambda c:c['after']['serviceConfig'].update(secretEnvironmentVariables=[{'key':'secret'}]))
        for mutate in mutations:
            c=copy.deepcopy(self.args); mutate(c)
            with self.assertRaises(ValueError): m.verify(**c)

    def test_dynamic_links_cannot_escape_target_repo_or_misrepresent_new_exported_image_evidence(self):
        mutations=(lambda c:c['revision']['containers'][0].update(image='foreign@sha256:'+'a'*64),
            lambda c:c['revision']['containers'][0].update(image=c['revision']['containers'][0]['image'].replace('approve_employee','create_employee')),
            lambda c:c['run']['template']['containers'][0].update(image=c['run']['template']['containers'][0]['image']+'@sha256:'+'b'*64),
            lambda c:c['build']['results'].update(images=[]),lambda c:c['build'].update(images=[]),
            lambda c:c['build'].update(artifacts={'images':[]}),
            lambda c:c['build']['results'].update(buildStepImages=[None]),
            lambda c:c['build']['results'].update(buildStepResults={'build':{'sensitive':'text'}}))
        for mutate in mutations:
            c=copy.deepcopy(self.args); mutate(c)
            with self.assertRaises(ValueError): m.verify(**c)

    def test_no_freshness_or_build_authority_from_archive_bytes_and_internal_hashes(self):
        c=copy.deepcopy(self.args); c['prepared']['buildAuthorized']=True
        with self.assertRaises(ValueError): m.verify(**c)
        c=copy.deepcopy(self.args); c['payload']+=b'wrong'
        with self.assertRaises(ValueError): m.verify(**c)
        c=copy.deepcopy(self.args); c['source_byte_receipt']['sourceReuseAuthorized']=True
        with self.assertRaisesRegex(ValueError,'NEXT_PRIOR_BYTE_RECEIPT'): m.verify(**c)
        with self.assertRaisesRegex(ValueError,'NEXT_POSTCHECK_PIN'):
            self.real_pinned('package8-next-disabled-integration.py','0'*64)
        source=(ROOT/'tools/package8-next-disabled-postcheck.py').read_text()
        self.assertIn('reviewedIndependentImagePinMatched=False',source)
        self.assertNotIn('http.client',source)

    def test_exact_unknown_prior_and_effective_service_scaling_are_not_coerced(self):
        c=copy.deepcopy(self.args); prior=c['prepared']['request']['before']; prior['state']='UNKNOWN'
        i=self.integration
        with patch.dict(i.plan.TARGET_PINS,{i.NEXT:i.flow.plan.digest(i.flow.context.function_record(prior,i.NEXT)[0])}):
            c['prepared']['request']=i.plan.prepare_request(i.NEXT,prior,c['payload'],c['source_metadata'])
            c['run']['scaling']={'maxInstanceCount':20,'scalingMode':'AUTOMATIC'}
            self.assertEqual(m.verify(**c)['configuration'],'PASS')
            self.assertEqual(c['prepared']['request']['before']['state'],'UNKNOWN')
            c['run']['scaling']['minInstanceCount']=1
            with self.assertRaises(ValueError): m.verify(**c)


if __name__=='__main__': unittest.main()
