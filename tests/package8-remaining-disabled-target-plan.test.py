"""Synthetic target records plus exact preserved ZIP; offline, no SDK execution."""
import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
m=load('remaining_plan','tools/package8-remaining-disabled-target-plan.py')
fixtures=load('init_cases','tests/package8-sdk14-runtime-initialization.test.py')
PAYLOAD=(ROOT/'output/package8-script-policy-3139c79/source.zip').read_bytes()


class RemainingTests(unittest.TestCase):
    def before(self,target): return fixtures.case(target)[0]['before']
    def pins(self,before):
        target=before['name'].rsplit('/',1)[1]
        return patch.object(m,'TARGET_PINS',{**m.TARGET_PINS,target:m.corrected.digest({k:before.get(k) for k in m.corrected.SELECTED})})
    def prepare(self,before):
        return m.prepare_request(before['name'].rsplit('/',1)[1],before,PAYLOAD,dict(m.SOURCE_METADATA))
    def test_all_six_exact_disabled_requests_without_mutation_or_authority(self):
        self.assertEqual(tuple(m.TARGET_PINS),m.historical.context.NAMES[1:])
        self.assertEqual(tuple(m.TARGET_PINS.values()),m.historical.SIBLING_PINS)
        for target in m.TARGET_PINS:
            before=self.before(target); original=copy.deepcopy(before)
            with self.pins(before): request=self.prepare(before)
            self.assertEqual(before,original)
            self.assertEqual(request['body']['name'],before['name'])
            self.assertEqual(request['body']['buildConfig']['source'],{'storageSource':dict(m.SOURCE)})
            service=request['body']['serviceConfig']
            self.assertEqual(service['environmentVariables']['FUNCTION_TARGET'],target)
            self.assertEqual(service['environmentVariables']['PAL_EMPLOYEE_LINK_ACTIVATION_MODE'],'disabled')
            self.assertEqual((service['maxInstanceCount'],service['maxInstanceRequestConcurrency']),(1,1))
            self.assertEqual(set(request['body']),{'name','buildConfig','serviceConfig','labels'})
            for key in ('buildAuthorized','sourceReuseAuthorized','sourceIntegrityVerified','builderEffectiveAccessVerified',
                        'freshObservationVerified','apiCompareAndSwap','deploymentAuthorized','nextFunctionAuthorized',
                        'package8Complete','releaseReady'): self.assertIs(request[key],False)
    def test_first_foreign_project_and_nonexact_target_deny(self):
        before=self.before(next(iter(m.TARGET_PINS)))
        for target in ('createEmployeeLinkPendingV1','APPROVEEMPLOYEELINKV1','unknown',None):
            with self.assertRaises(ValueError): m.prepare_request(target,before,PAYLOAD,dict(m.SOURCE_METADATA))
        with self.pins(before):
            before['name']=before['name'].replace('pal-safety-hub-staging','production')
            with self.assertRaises(ValueError): self.prepare(before)
    def test_any_selected_prior_change_denies_under_original_pin(self):
        before=self.before(next(iter(m.TARGET_PINS)))
        with self.pins(before):
            for key in m.corrected.SELECTED:
                changed=copy.deepcopy(before); changed[key]='unexpected'
                with self.assertRaises(ValueError):
                    m.prepare_request(before['name'].rsplit('/',1)[1],changed,PAYLOAD,dict(m.SOURCE_METADATA))
    def test_conflicting_runtime_secret_trigger_or_owner_denies_even_with_reviewed_fixture_pin(self):
        mutations=(lambda b:b.update(state='ACTIVE'),lambda b:b.update(eventTrigger={'eventType':'unexpected'}),
                   lambda b:b.update(serviceConfig={'maxInstanceCount':2}),
                   lambda b:b.update(serviceConfig={'secretEnvironmentVariables':[{'key':'secret'}]}),
                   lambda b:b['labels'].update({'deployment-codebase':'other'}),
                   lambda b:b['buildConfig'].update(entryPoint='other'))
        for mutate in mutations:
            before=self.before(next(iter(m.TARGET_PINS))); mutate(before)
            with self.pins(before),self.assertRaises(ValueError): self.prepare(before)
    def test_exact_source_fields_and_bytes_required(self):
        before=self.before(next(iter(m.TARGET_PINS)))
        with self.pins(before):
            for key in m.SOURCE_METADATA:
                metadata=dict(m.SOURCE_METADATA); metadata[key]='wrong'
                with self.assertRaises(ValueError): m.prepare_request(next(iter(m.TARGET_PINS)),before,PAYLOAD,metadata)
            with self.assertRaises(ValueError): m.prepare_request(next(iter(m.TARGET_PINS)),before,PAYLOAD+b'changed',dict(m.SOURCE_METADATA))
    def test_repeated_observation_and_request_tampering_deny(self):
        before=self.before(next(iter(m.TARGET_PINS)))
        with self.pins(before):
            request=self.prepare(before)
            result=m.verify_repeated_observation(request,before,PAYLOAD,dict(m.SOURCE_METADATA))
            self.assertIs(result['freshObservationVerified'],False)
            for mutate in (lambda r:r['body']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
                           lambda r:r.update(mask='name'),lambda r:r.update(sourceReuseAuthorized=True)):
                changed=copy.deepcopy(request); mutate(changed)
                with self.assertRaises(ValueError): m.verify_repeated_observation(changed,before,PAYLOAD,dict(m.SOURCE_METADATA))
    def test_existing_managed_name_scope_already_includes_all_seven_not_generation_only(self):
        self.assertEqual(m.historical.grants.TARGETS['managed'][0],m.SOURCE['bucket'])
        self.assertEqual(m.historical.grants.TARGETS['managed'][1],tuple(n+'/function-source.zip' for n in m.historical.context.NAMES))
        binding=m.historical.grants.binding('managed')
        self.assertEqual(binding['role'],'roles/storage.objectViewer')
        self.assertNotIn('startsWith',binding['condition']['expression'])
        self.assertNotIn('generation',binding['condition']['expression'])


if __name__=='__main__': unittest.main()
