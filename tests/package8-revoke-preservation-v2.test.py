"""ACTIVE Function / failed Run regression through actual successor collector."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


v2=load('successor','tools/package8-revoke-preservation-v2.py')
fixture=load('previous_cases','tests/package8-revoke-preservation-read.test.py')


class Successor(unittest.TestCase):
    def setUp(self):
        self.case=fixture.Preservation('test_actual_collector_and_projection_18_7_with_failed_target_not_acceptance')
        self.case.setUp(); self.addCleanup(self.case.doCleanups)
        self.raw=(ROOT/'tools/package8-revoke-preservation-read.py').read_bytes()
        self.m=v2.successor(self.raw,v2.ROOT/'reader.py')
        self.case.args['target_before']['state']='ACTIVE'
        self.case.args['target_after']['state']='ACTIVE'
        self.case.args['snapshot']['FUNCTIONS_INVENTORY'][2]['state']='ACTIVE'
        self.case.saved_function['state']='ACTIVE'

    def collect(self):
        c=self.case
        return self.m.collect(c.reader,c.i,c.args['prepared'],c.saved_function,c.saved_service)

    def close(self,args):
        c=self.case
        return self.m.close(c.i,args['prepared'],args['snapshot'],args['target_before'],args['target_after'],
            args['source_metadata'],args['run'],args['policy'],c.saved_function,c.saved_service)

    def test_actual_18_7_active_function_failed_run_preservation_only(self):
        result=self.collect()
        self.assertEqual((len(self.case.commands),len(self.case.requests)),(18,7))
        self.assertTrue(result['functionStateSameSavedActive']); self.assertTrue(result['failedRunConditionPreserved'])
        self.assertNotIn('targetRemainsFailed',result)
        for k in ('thirdTargetAccepted','retryAllowed','package8Complete','releaseReady'):
            self.assertIs(result[k],False)

    def test_state_run_revision_status_and_all_security_drift_still_denies(self):
        for change in (
            lambda a:a['target_before'].update(state='FAILED'),
            lambda a:a['target_after'].update(state='DEPLOYING'),
            lambda a:a['run']['terminalCondition'].update(state='CONDITION_SUCCEEDED'),
            lambda a:a['run'].update(latestCreatedRevision=a['run']['latestCreatedRevision']+'wrong'),
            lambda a:a['run'].update(reconciling=True),
            lambda a:a['snapshot']['FUNCTIONS_INVENTORY'][0].update(state='FAILED'),
            lambda a:a['snapshot']['FUNCTIONS_INVENTORY'][1].update(updateTime='drift'),
            lambda a:a['snapshot']['FUNCTIONS_INVENTORY'][3].update(state='ACTIVE'),
            lambda a:a['snapshot']['runtimeKeys'].append({'name':'key'}),
            lambda a:a['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]),
            lambda a:a['source_metadata'].update(generation='1')):
            a=copy.deepcopy(self.case.args); change(a)
            with self.assertRaises(ValueError): self.close(a)

    def test_historical_pin_source_and_scope_unchanged(self):
        self.assertEqual((len(self.raw),hashlib.sha256(self.raw).hexdigest()),v2.READER_PIN)
        with self.assertRaises(ValueError): v2.successor(self.raw+b'\n',v2.ROOT/'reader.py')
        self.assertEqual(self.m.ROOT,v2.ROOT)
        # The original still rejects ACTIVE. Successor does not alter its module.
        c=self.case
        with self.assertRaises(ValueError): fixture.m.target_binding(c.i,c.args['target_before'],c.saved_function)


if __name__=='__main__': unittest.main()
