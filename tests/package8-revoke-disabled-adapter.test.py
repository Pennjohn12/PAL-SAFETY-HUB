"""Actual inherited bounded IO, third-target contract and synthetic TLS/files."""
import copy
import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


m=load('revoke_runtime','tools/package8-revoke-disabled-contract.py')
cases=load('revoke_cases','tests/package8-revoke-disabled-contract.test.py')
old=load('revoke_adapter_fixture','tests/package8-next-disabled-cloud-adapter.test.py')


class AdapterTests(unittest.TestCase):
    tick=old.AdapterTests.tick
    read_archive=old.AdapterTests.read_archive
    command=old.AdapterTests.command
    run_flow=old.AdapterTests.run_flow

    def setUp(self):
        old.AdapterTests.setUp(self)
        self.new=cases.RevokeTests('test_exact_next_target_and_two_completed_pins_without_historical_mutation')
        self.new.setUp(); self.addCleanup(self.new.doCleanups)
        args=self.new.provider_args()
        flow,adapter=m.runtime()
        flow.integration=self.new.i; flow.Once=m.sequence(self.new.i)
        self.flow=flow; self.args=args; self.memory=self.new.io(args)
        prior=self.adapter
        self.adapter=adapter.Adapter(prior.base,flow,prior.upload,prior.transport,
            {**prior.decision,'function':flow.integration.identity()})
        self.adapter.started=0; self.adapter.monotonic=lambda:self.clock
        self.adapter.utc=lambda:self.args['completed'] if self.adapter.patch_sent else self.args['started']
        self.adapter.sleep=lambda seconds:self.tick(seconds)
        p=patch.object(old.a,'EVIDENCE',adapter.EVIDENCE); p.start(); self.addCleanup(p.stop)

    def response(self,host,path,method,body):
        if host=='storage.googleapis.com' and 'revokeEmployeeLinkV1%2Ffunction-source.zip?generation=' in path:
            self.assertEqual(method,'GET'); return self.args['managed_metadata']
        return old.AdapterTests.response(self,host,path,method,body)

    def test_revoke_actual_adapter_full_sequence_counts_and_token_clear(self):
        result=self.run_flow()
        self.assertEqual(result['status'],'LOCAL_NEXT_DISABLED_FLOW_MATCH',result)
        self.assertEqual((self.adapter.cli,self.adapter.http,self.adapter.patch_attempts),(32,17,1))
        patches=[r for r in self.requests if r[2]=='PATCH']
        self.assertEqual(len(patches),1)
        self.assertIn('/functions/revokeEmployeeLinkV1?',patches[0][1])
        self.assertFalse(any('/functions/approveEmployeeLinkV1?' in r[1] for r in self.requests))
        self.assertIsNone(self.adapter.token)
        self.assertFalse(result['releaseReady']); self.assertFalse(result['checks']['independentImageAttestationVerified'])
        self.assertTrue(all(p.parent==m.REMOTE for p in self.opens))

    def test_revoke_approval_cannot_reuse_approve_or_stale_day_and_no_io(self):
        for key,value in (('function',self.new.i.FIRST),('utcDate','2020-01-01'),('oneDisabledUpdateApproved',False)):
            prior=copy.deepcopy(self.adapter.decision); self.adapter.decision[key]=value
            with self.assertRaises(ValueError): self.adapter.claim({'function':self.new.i.identity(),'attemptConsumed':True})
            self.assertEqual(self.commands,[]); self.assertEqual(self.requests,[]); self.assertEqual(self.opens,[])
            self.adapter.decision=prior

    def test_revoke_ambiguous_patch_never_replayed_and_private_policy_denial(self):
        self.ambiguous_patch=True
        result=self.run_flow(); self.assertEqual(result['status'],'STOP')
        self.assertEqual(self.adapter.patch_attempts,1)
        count=len(self.requests)
        with self.assertRaises(ValueError): self.adapter._exchange('patch',b'{}')
        self.assertEqual(count,len(self.requests)); self.assertIsNone(self.adapter.token)


# Explicit suite prevents repeating the historical base class tests.
if __name__=='__main__':
    suite=unittest.TestSuite(AdapterTests(name) for name in (
        'test_revoke_actual_adapter_full_sequence_counts_and_token_clear',
        'test_revoke_approval_cannot_reuse_approve_or_stale_day_and_no_io',
        'test_revoke_ambiguous_patch_never_replayed_and_private_policy_denial'))
    result=unittest.TextTestRunner().run(suite)
    raise SystemExit(not result.wasSuccessful())
