"""Reverify saved observations through real pure checkers; no remote execution."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
m=load('saved_relink_binding','tools/package8-relink-saved-binding.py')
candidate=load('saved_relink_candidate','tools/package8-relink-disabled-contract.py')
fixtures=load('saved_existing_fixtures','tests/package8-revoke-existing-service-postcheck.test.py')

class Saved(unittest.TestCase):
    def setUp(self):
        self.h=fixtures.Existing('test_actual_old_service_succeeds_without_mutation_or_attestation')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.a=self.h.a; self.i=self.h.h.i; self.checker=self.h.checker()
        self.snapshot=copy.deepcopy(self.h.h.snapshot)
        self.snapshot['FUNCTIONS_INVENTORY'][2]=copy.deepcopy(self.a['after'])
        self.operation=self.i.operation(self.a['completed_operation'])
        checks=self.checker.verify(**self.a)
        preservation=self.i.verify_final(self.a['prepared'],self.snapshot,self.a['after'],self.a['payload'],self.a['source_metadata'])
        result={'status':'PROVIDER_AND_SELECTED_PRESERVATION_MATCH','historicalReason':'NEW_BACKING_SERVICE_WINDOW',
            'checks':checks,'preservation':preservation,'cli':18,'http':11,'readOnly':True,'rawOperationRetrieved':True,
            'currentReadbackOnly':True,'failureTimeObservations':False,'independentImageAttestationVerified':False,
            'package8Complete':False,'releaseReady':False,'retryAllowed':False}
        obs={'observedAt':self.a['completed'],'operation':copy.deepcopy(self.a['completed_operation']),
            'values':{k:copy.deepcopy(self.a[k]) for k in ('after','run','policy','build','revision','managed_metadata')},
            'failureTimeObservations':False,'operationCarrierReconstructed':False}
        self.values={'result.json':result,'observations.json':obs,'snapshot.json':self.snapshot,
            'metadata-01.json':copy.deepcopy(self.a['completed_operation']),
            'metadata-10.json':self.a['source_metadata'],'metadata-11.json':copy.deepcopy(self.a['after'])}
        for n,key in enumerate(('after','run','policy','build','revision','managed_metadata'),2):
            self.values[f'metadata-{n:02}.json']=copy.deepcopy(self.a[key])
        self.c=types.SimpleNamespace(CAP=2097152,parse=json.loads,read=self.read)
        self.items=(fixtures.fixtures.m,self.i,None,None,None,None,None,self.checker,self.a['prepared'],
            {'started':self.a['started']},self.operation,self.a['payload'],self.a['source_byte_receipt'])
        old=self.h.h.i0; base=candidate.baseline()
        fake=types.SimpleNamespace(integration=lambda:old,COMPLETED_PINS=dict(old.COMPLETED_PINS),
            postcheck=base.postcheck,pinned=base.pinned)
        p=patch.object(candidate,'baseline',return_value=fake); p.start(); self.addCleanup(p.stop)

    def read(self,path,cap=2097152):
        self.assertEqual(path.parent,m.SAVED)
        raw=json.dumps(self.values[path.name],sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'
        self.assertLessEqual(len(raw),cap); return raw

    def test_actual_saved_recheck_and_exact_fourth_preparation_only(self):
        before=copy.deepcopy(self.values)
        result=m.derive(self.c,self.items,candidate)
        self.assertEqual(set(result),{'REVOKE_SELECTED','READBACK_RESULT','OBSERVATIONS','SNAPSHOT','RELINK_BEFORE','RELINK_BODY','RELINK_PROTECTED'})
        self.assertEqual(result['REVOKE_SELECTED'],before['result.json']['preservation']['targetSelectedSha256'])
        self.assertEqual(result['READBACK_RESULT'],hashlib.sha256(self.read(m.SAVED/'result.json')).hexdigest())
        self.assertEqual(before,self.values)

    def test_corrupted_saved_provider_binding_cannot_be_promoted(self):
        self.values['observations.json']['values']['revision']['conditions'][0]['state']='CONDITION_FAILED'
        # Even coherent stored observations+per-response mutation must face the
        # actual health verifier, not just a successful receipt flag.
        self.values['metadata-06.json']=copy.deepcopy(self.values['observations.json']['values']['revision'])
        with self.assertRaises(ValueError): m.derive(self.c,self.items,candidate)

    def test_receipt_scope_flags_and_raw_operation_mismatch_deny(self):
        self.values['result.json']['releaseReady']=True
        with self.assertRaises(ValueError): m.derive(self.c,self.items,candidate)
        self.values['result.json']['releaseReady']=False
        self.values['metadata-01.json']['metadata']['buildName']+='wrong'
        with self.assertRaises(ValueError): m.derive(self.c,self.items,candidate)

    def test_selected_sibling_drift_and_reconstructed_operation_deny(self):
        self.values['observations.json']['operationCarrierReconstructed']=True
        with self.assertRaises(ValueError): m.derive(self.c,self.items,candidate)
        self.values['observations.json']['operationCarrierReconstructed']=False
        self.values['snapshot.json']['FUNCTIONS_INVENTORY'][0]['state']='FAILED'
        with self.assertRaises(ValueError): m.derive(self.c,self.items,candidate)

    def test_pins_and_no_execution_transport_write_surface(self):
        self.assertEqual(hashlib.sha256((ROOT/'tools/package8-relink-disabled-contract.py').read_bytes()).hexdigest(),m.CONTRACT_PIN[1])
        self.assertEqual(hashlib.sha256((ROOT/'tools/package8-revoke-completed-read.py').read_bytes()).hexdigest(),m.READER_PIN[1])
        text=(ROOT/'tools/package8-relink-saved-binding.py').read_text()
        for forbidden in ('HTTPSConnection','subprocess','io.session(','.command(','.request(','.write(','.unlink(','.save('):
            self.assertNotIn(forbidden,text)

    def test_two_file_packaging_pins_compile_only_and_no_execution(self):
        package=load('saved_two_file_package','tools/package8-relink-saved-package.py')
        self.assertEqual(set(package.PINS),{'summary.py','relink-contract.py'})
        for name,(relative,size,sha) in package.PINS.items():
            raw=(ROOT/relative).read_bytes()
            self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(size,sha))
            compile(raw,name,'exec')
        text=(ROOT/'tools/package8-relink-saved-package.py').read_text()
        self.assertIn("(OUT/'invoke.py').open('xb')",text)
        for forbidden in ('subprocess','http.client','HTTPSConnection',"module.main(",'exec(invoke'):
            self.assertNotIn(forbidden,text)

if __name__=='__main__': unittest.main()
