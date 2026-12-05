import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    value=importlib.util.module_from_spec(spec); spec.loader.exec_module(value); return value
m=load('preservation_closure','tools/package8-next-preservation-closure.py')
fixtures=load('closure_existing','tests/package8-next-disabled-integration.test.py')

class ClosureTests(unittest.TestCase):
    def setUp(self):
        case=fixtures.IntegrationTests('test_module_has_no_executor_transport_or_mutation_entrypoint')
        case.setUp(); self.addCleanup(case.doCleanups)
        prepared,snapshot,after=case.final()
        self.i=fixtures.m
        patcher=patch.object(m,'integration',return_value=self.i); patcher.start(); self.addCleanup(patcher.stop)
        run={'name':'projects/pal-safety-hub-staging/locations/us-central1/services/approveemployeelinkv1'}
        policy={'version':3,'etag':'fixed'}
        values={'after':after,'run':run,'policy':policy,'build':{},'revision':{},'managed_metadata':{}}
        raw=json.dumps({'observedAt':'2026-10-22T12:00:00Z','values':values,
            'operationCarrierReconstructedFromSavedProjection':True,'failureTimeObservations':False},sort_keys=True).encode()
        recheck={'status':'MATCH_NOT_ACCEPTANCE','reason':'SAVED_PROVIDER_CHECKS_MATCH','stage':'POSTCHECK',
            'savedEvidenceOnly':True,'observationSha256':hashlib.sha256(raw).hexdigest(),
            'credentialsUsed':False,'apiRequests':0,'operationCarrierReconstructed':True,
            'failureTimeObservation':False,'finalPreservationVerified':False,'releaseReady':False}
        self.args=dict(prepared=prepared,observation_raw=raw,recheck_result=recheck,snapshot=snapshot,
            target_before=copy.deepcopy(after),target_after=after,run=run,policy=policy,
            payload=fixtures.PAYLOAD,source_metadata=dict(self.i.plan.SOURCE_METADATA))

    def test_actual_existing_preservation_and_limited_credit_without_input_changes(self):
        original=copy.deepcopy(self.args); result=m.verify(**self.args)
        self.assertEqual(result['status'],'LOCAL_SELECTED_PRESERVATION_CLOSURE_MATCH')
        self.assertTrue(result['sixOtherFunctionsPreserved']); self.assertEqual(self.args,original)
        for key in ('freshObservationProvenanceVerified','fullInheritedIamVerified','independentImageAttestationVerified',
                    'sourceToImageAttestationVerified','package8Complete','releaseReady','nextFunctionAuthorized','buildAuthorized'):
            self.assertIs(result[key],False)

    def test_other_functions_nonp8_or_authority_drift_denies(self):
        for mutate in (lambda a:a['snapshot']['FUNCTIONS_INVENTORY'][0].update(state='FAILED'),
            lambda a:a['snapshot']['FUNCTIONS_INVENTORY'][3].update(state='ACTIVE'),
            lambda a:a['snapshot']['RUN_EAST'][0]['status'].update(drift=True),
            lambda a:a['snapshot']['runtimeKeys'].append({'name':'unexpected'})):
            args=copy.deepcopy(self.args); mutate(args)
            with self.assertRaises(ValueError): m.verify(**args)

    def test_target_run_private_policy_or_source_changes_deny(self):
        for mutate in (lambda a:a['target_before'].update(updateTime='changed'),
            lambda a:a['target_after']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
            lambda a:a['run'].update(reconciling=True),
            lambda a:a['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]),
            lambda a:a['source_metadata'].update(generation='1')):
            args=copy.deepcopy(self.args); mutate(args)
            with self.assertRaises(ValueError): m.verify(**args)

    def test_saved_hash_types_extra_fields_and_provenance_cannot_be_promoted(self):
        for change in ({'releaseReady':True},{'savedEvidenceOnly':1},{'extra':False},
                       {'observationSha256':'a'*64},{'operationCarrierReconstructed':False}):
            args=copy.deepcopy(self.args); args['recheck_result'].update(change)
            with self.assertRaises(ValueError): m.verify(**args)
        with self.assertRaises(ValueError): m.parse(b'{"same":1,"same":2}')

if __name__=='__main__': unittest.main()
