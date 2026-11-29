"""New affected cases only; actual old collector/snapshot and revoke projection."""
import copy
import hashlib
import importlib.util
import io
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


m=load('revoke_preservation','tools/package8-revoke-preservation-read.py')
rf=load('read_fixture','tests/package8-next-preservation-read.test.py')
vf=load('revoke_fixture','tests/package8-revoke-disabled-contract.test.py')


class Preservation(unittest.TestCase):
    # Borrow the bounded synthetic metadata transport, not its existing tests.
    command=rf.ReaderTests.command

    def setUp(self):
        rf.ReaderTests.setUp(self)
        case=vf.RevokeTests('test_exact_next_target_and_two_completed_pins_without_historical_mutation')
        case.setUp(); self.addCleanup(case.doCleanups)
        prepared,snapshot,after=case.final(); self.i=case.i
        after['state']='FAILED'; after['updateTime']='2026-10-22T13:00:00Z'
        service='projects/pal-safety-hub-staging/locations/us-central1/services/revokeemployeelinkv1'
        revision=service+'/revisions/revokeemployeelinkv1-00001-abc'
        after['serviceConfig'].update(service=service,revision=revision.rsplit('/',1)[-1])
        snapshot['FUNCTIONS_INVENTORY'][2]=copy.deepcopy(after)
        self.saved_function={k:copy.deepcopy(after[k]) for k in ('name','state','updateTime')}
        self.saved_function.update(serviceConfig={k:after['serviceConfig'][k] for k in ('service','revision')},
            buildConfig={'runtime':'nodejs22','entryPoint':'revokeEmployeeLinkV1'})
        self.saved_service={'name':service,'updateTime':'2026-10-22T13:00:00Z','latestCreatedRevision':revision,
            'terminalCondition':{'state':'CONDITION_FAILED'},'conditions':[]}
        self.args=dict(prepared=prepared,snapshot=snapshot,target_before=copy.deepcopy(after),target_after=after,
            source_metadata=dict(self.i.plan.SOURCE_METADATA),run=copy.deepcopy(self.saved_service),policy={'version':3})
        self.c=rf.m
        self.reader=self.c.Collector(self.i,self.backend,self.session,self.snapshot)

    def collect(self):
        return m.collect(self.reader,self.i,self.args['prepared'],self.saved_function,self.saved_service)

    def close(self,a):
        return m.close(self.i,a['prepared'],a['snapshot'],a['target_before'],a['target_after'],
            a['source_metadata'],a['run'],a['policy'],self.saved_function,self.saved_service)

    def test_actual_collector_and_projection_18_7_with_failed_target_not_acceptance(self):
        result=self.collect()
        self.assertEqual((len(self.commands),len(self.requests)),(18,7))
        self.assertTrue(result['twoCompletedTargetsPreserved']); self.assertTrue(result['targetRemainsFailed'])
        for key in ('thirdTargetAccepted','retryAllowed','package8Complete','releaseReady','imageAttestationVerified'):
            self.assertIs(result[key],False)
        with self.assertRaises(ValueError): self.reader._exchange('RUN')
        with self.assertRaises(ValueError): self.reader.dispatch([self.c.GCLOUD,'builds','submit'],self.c.CAP)
        self.assertEqual((len(self.commands),len(self.requests)),(18,7))

    def test_security_drift_and_new_revision_or_state_denies(self):
        for change in (
            lambda a:a['snapshot']['FUNCTIONS_INVENTORY'][0].update(state='FAILED'),
            lambda a:a['snapshot']['FUNCTIONS_INVENTORY'][1].update(updateTime='drift'),
            lambda a:a['snapshot']['FUNCTIONS_INVENTORY'][3].update(state='ACTIVE'),
            lambda a:a['snapshot']['runtimeKeys'].append({'name':'key'}),
            lambda a:a['target_before'].update(state='ACTIVE'),
            lambda a:a['target_after'].update(updateTime='drift'),
            lambda a:a['target_after']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
            lambda a:a['run'].update(latestCreatedRevision=a['run']['latestCreatedRevision']+'wrong'),
            lambda a:a['run'].update(reconciling=True),
            lambda a:a['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]),
            lambda a:a['source_metadata'].update(generation='1')):
            a=copy.deepcopy(self.args); change(a)
            with self.assertRaises(ValueError): self.close(a)

    def test_wrong_account_and_http_error_stop_without_body_or_retry(self):
        self.bad_account=True
        with self.assertRaises(ValueError): self.collect()
        self.assertEqual((len(self.commands),len(self.requests)),(1,0))
        self.bad_account=False; self.commands.clear()
        self.reader=self.c.Collector(self.i,self.backend,self.session,self.snapshot); self.status=403
        with self.assertRaises(ValueError): self.collect()
        self.assertEqual((len(self.commands),len(self.requests),self.response_reads),(4,1,0))

    def test_main_claim_before_session_fixed_result_and_token_finally(self):
        runner=(ROOT/'tools/package8-revoke-preservation-read.py').read_bytes()
        def read(path,pin=None,cap=self.c.CAP):
            if path==m.CAPSULE/'preflight.json': return self.c.canonical(self.args['prepared'])
            self.assertEqual(path,m.ROOT/'reader.py'); self.assertEqual(pin,(len(runner),hashlib.sha256(runner).hexdigest())); return runner
        original_collector=self.c.Collector
        def collector(*args):
            self.assertIn('attempt.claim',self.files)
            self.reader=original_collector(*args); return self.reader
        out=io.StringIO()
        with patch.object(m,'core',return_value=self.c),patch.object(m,'assets',return_value=(self.i,self.backend,self.session,self.snapshot,self.args['prepared'],self.saved_function,self.saved_service)), \
             patch.object(m,'__file__',str(m.ROOT/'reader.py')),patch.object(self.c,'directory'),patch.object(self.c,'read',side_effect=read), \
             patch.object(m.Path,'lstat',return_value=types.SimpleNamespace(st_size=len(runner))), \
             patch.object(m.Path,'iterdir',return_value=iter([m.ROOT/'reader.py',m.ROOT/'preservation-core.py'])), \
             patch.object(self.c,'Collector',side_effect=collector),patch.object(m.sys,'stdout',out):
            self.assertEqual(m.main(['--sha256',hashlib.sha256(runner).hexdigest()]),0,out.getvalue())
        self.assertIsNone(self.reader.token)
        self.assertIn('POSTFAIL_PRESERVATION_MATCH',out.getvalue()); self.assertIn('CLI=18|HTTP=7',out.getvalue())
        self.assertFalse(self.files['result.json']['retryAllowed'])

    def test_pins_and_no_mutation_call_surface(self):
        core=(ROOT/'tools/package8-next-preservation-read.py').read_bytes()
        manifest=(ROOT/'output/package8-revoke-disabled-capsule-20261022-v1/dependencies.json').read_bytes()
        self.assertEqual((len(core),hashlib.sha256(core).hexdigest()),m.CORE_PIN)
        self.assertEqual((len(manifest),hashlib.sha256(manifest).hexdigest()),m.MANIFEST_PIN)
        body=(ROOT/'tools/package8-revoke-preservation-read.py').read_text()
        self.assertNotIn("request('PATCH'",body); self.assertNotIn('logging.googleapis.com',body)


if __name__=='__main__': unittest.main()
