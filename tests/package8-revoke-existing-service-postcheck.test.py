"""Regression uses the actual reviewed provider stack, synthetic metadata only."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
m=load('existing_service','tools/package8-revoke-existing-service-postcheck.py')
fixtures=load('existing_retry_fixtures','tests/package8-revoke-retry-contract.test.py')

class Existing(unittest.TestCase):
    def setUp(self):
        self.h=fixtures.Retry('test_exact_repeated_request_and_no_authority_promotion')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.a=self.h.args(); self.prior=copy.deepcopy(self.a['run'])
        self.prior['createTime']='2026-10-01T00:00:00Z'
        self.a['run']['createTime']=self.prior['createTime']
        digest=hashlib.sha256(self.h.i.flow.plan.canonical(self.prior)+b'\n').hexdigest()
        p=patch.object(fixtures.m,'RUN_PIN',digest); p.start(); self.addCleanup(p.stop)

    def checker(self): return m.prepare(fixtures.m,self.h.i,self.prior)

    def test_actual_old_service_succeeds_without_mutation_or_attestation(self):
        before=copy.deepcopy(self.a)
        with self.assertRaisesRegex(ValueError,'NEW_BACKING_SERVICE_WINDOW'):
            fixtures.m.postcheck(self.h.i).verify(**self.a)
        result=self.checker().verify(**self.a)
        self.assertEqual(result['status'],'LOCAL_NEXT_TARGET_PROVIDER_LINKS_MATCH')
        self.assertFalse(result['releaseReady']); self.assertFalse(result['independentImageAttestationVerified'])
        self.assertEqual(self.a,before)

    def test_creation_replacement_stale_update_and_health_denied(self):
        for mutate in (
            lambda a:a['run'].update(createTime='2026-10-02T00:00:00Z'),
            lambda a:a['run'].update(createTime=a['started']),
            lambda a:a['run'].update(updateTime='2026-10-01T00:00:00Z'),
            lambda a:a['revision']['conditions'][0].update(state='CONDITION_FAILED'),
            lambda a:a['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]),
            lambda a:a['completed_operation']['metadata'].update(target='projects/pal-safety-hub-staging/locations/us-central1/functions/approveEmployeeLinkV1')):
            a=copy.deepcopy(self.a); mutate(a)
            with self.assertRaises(ValueError): self.checker().verify(**a)

    def test_prior_pin_and_identity_denied(self):
        for key in ('createTime','name','updateTime'):
            bad=copy.deepcopy(self.prior); bad[key]='drift'
            with self.assertRaisesRegex(ValueError,'EXISTING_SERVICE_PRIOR_PIN'):
                m.prepare(fixtures.m,self.h.i,bad)

if __name__=='__main__': unittest.main()
