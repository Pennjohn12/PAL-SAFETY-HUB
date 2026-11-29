"""Actual pinned session/snapshot, fake TLS/CLI only; no cloud execution."""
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
    s=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
m=load('completed_reader','tools/package8-revoke-completed-read.py')
core=load('completed_core','tools/package8-next-preservation-read.py')
fixtures=load('completed_fixtures','tests/package8-revoke-retry-contract.test.py')
commands=load('completed_cli_fixture','tests/package8-next-preservation-read.test.py')

class Read(unittest.TestCase):
    def setUp(self):
        self.h=fixtures.Retry('test_exact_repeated_request_and_no_authority_promotion')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.a=self.h.args(); self.i=self.h.i
        self.snap=copy.deepcopy(self.h.snapshot)
        self.snap['FUNCTIONS_INVENTORY'][2]=copy.deepcopy(self.a['after'])
        self.args={'snapshot':self.snap}; self.commands=[]; self.requests=[]; self.files={}
        self.bad_account=False; self.status=200; self.response_reads=0; self.drift=False
        sr=(ROOT/'tools/package8-next-postcheck-diagnostic.py').read_bytes()
        session=core.method(sr,m.DIAG_PIN,'ReadOnly','session')
        raw=(ROOT/'tools/package8-next-disabled-cloud-adapter.py').read_bytes()
        snapshot=core.method(raw,(13533,'b70ee1e5c46372181c3943fbbf3dd98b67b3472a435679a13aca191e58836f04'),'Adapter','snapshot')
        self.backend=types.SimpleNamespace(command=lambda a,c:commands.ReaderTests.command(self,a,c))
        self.reader=m.collector(core)(self.i,self.backend,session,snapshot)
        self.saved=self.i.operation(self.a['completed_operation'])
        owner=self
        class Connection:
            def __init__(self,host,**kwargs):
                owner.assertEqual(kwargs['timeout'],30); self.host=host
            def request(self,method,path,headers):
                owner.assertEqual(method,'GET'); owner.assertIn('Authorization',headers)
                label=owner.reader.expected[len(owner.requests)]
                owner.assertEqual((self.host,path),owner.reader.routes[label])
                owner.requests.append(label)
                mapping={'OPERATION':owner.a['completed_operation'],'TARGET_BEFORE':owner.a['after'],
                    'TARGET_AFTER':owner.a['after'],'RUN':owner.a['run'],'POLICY':owner.a['policy'],
                    'BUILD':owner.a['build'],'REVISION':owner.a['revision'],'MANAGED':owner.a['managed_metadata'],
                    'uploadIam':owner.snap['uploadPolicy'],'managedIam':owner.snap['managedPolicy'],'SOURCE':owner.a['source_metadata']}
                self.value=copy.deepcopy(mapping[label])
                if owner.drift and label=='TARGET_AFTER': self.value['drift']=True
            def getresponse(self): self.status=owner.status; return self
            def getheader(self,n,d): return d
            def read(self,cap): owner.response_reads+=1; return core.canonical(self.value)
            def close(self): pass
        def save(name,value):
            if name in self.files: raise FileExistsError('private')
            self.files[name]=copy.deepcopy(value)
        for p in (patch.object(m.http.client,'HTTPSConnection',Connection),patch.object(core,'save',side_effect=save)):
            p.start(); self.addCleanup(p.stop)

    # CLI fixture uses unittest assertions and the exact reviewed snapshot map.
    def test_actual_collection_exact_budget_preserved_raw_operation_and_snapshot(self):
        op,values,observed,snapshot,source=m.collect(core,self.reader,self.i,self.saved)
        self.assertEqual(op,self.a['completed_operation'])
        self.assertEqual((self.reader.cli,self.reader.dispatched,self.reader.http),(18,18,11))
        self.assertEqual(len(self.commands),18); self.assertEqual(len(self.requests),11)
        self.assertIn('observations.json',self.files); self.assertIn('snapshot.json',self.files)
        self.assertFalse(self.files['observations.json']['operationCarrierReconstructed'])
        self.i.verify_final(self.a['prepared'],snapshot,values['after'],self.a['payload'],source)
        with self.assertRaises(ValueError): self.reader._exchange('OPERATION')
        with self.assertRaises(ValueError): self.reader.dispatch([core.GCLOUD,'builds','submit'],core.CAP)
        self.assertEqual((len(self.commands),len(self.requests)),(18,11))

    def test_redirect_no_body_no_retry(self):
        self.status=302
        with self.assertRaises(ValueError): m.collect(core,self.reader,self.i,self.saved)
        self.assertEqual((len(self.commands),len(self.requests),self.response_reads),(4,1,0))

    def test_wrong_account_before_get_and_operation_binding(self):
        self.bad_account=True
        with self.assertRaises(ValueError): m.collect(core,self.reader,self.i,self.saved)
        self.assertEqual((len(self.commands),len(self.requests)),(1,0))

    def test_final_drift_stops_after_evidence_saved(self):
        self.drift=True
        with self.assertRaisesRegex(ValueError,'READBACK_TARGET_DRIFT'): m.collect(core,self.reader,self.i,self.saved)
        self.assertIn('observations.json',self.files); self.assertIn('snapshot.json',self.files)
        self.assertEqual((len(self.commands),len(self.requests)),(18,11))

    def test_checker_pin_and_read_only_surface(self):
        raw=(ROOT/'tools/package8-revoke-existing-service-postcheck.py').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),m.CHECKER_SHA)
        source=(ROOT/'tools/package8-revoke-completed-read.py').read_text()
        for forbidden in ("request('PATCH'","request('POST'",'unlink(', 'rmtree(', 'print-access-token\''):
            self.assertNotIn(forbidden,source)
        self.assertIn('io.token=None',source)

    def test_main_postcheck_failure_retains_capture_clears_token_and_sanitizes(self):
        raw=(ROOT/'tools/package8-revoke-completed-read.py').read_bytes()
        diag=load('main_fixed_classifier','tools/package8-next-postcheck-diagnostic.py')
        failing=types.SimpleNamespace(verify=lambda **kwargs:(_ for _ in ()).throw(ValueError('sensitive arbitrary text')))
        assets=(fixtures.m,self.i,self.backend,None,None,diag,set(),failing,self.a['prepared'],
            {'started':self.a['started']},self.saved,self.a['payload'],self.a['source_byte_receipt'])
        out=io.StringIO()
        with patch.object(m,'load_core',return_value=core),patch.object(m,'storage'), \
             patch.object(m,'assets',return_value=assets),patch.object(m,'collector',return_value=lambda *a:self.reader), \
             patch.object(core,'read',return_value=raw),patch.object(m,'__file__',str(m.ROOT/'reader.py')), \
             patch.object(m.sys,'argv',['reader.py','--sha256',hashlib.sha256(raw).hexdigest()]), \
             patch.object(m.Path,'lstat',return_value=types.SimpleNamespace(st_size=len(raw))), \
             patch.object(m.Path,'iterdir',return_value=iter([m.ROOT/n for n in ('reader.py','existing-service.py','preservation-core.py')])), \
             patch.object(m.sys,'stdout',out):
            result=m.main()
        self.assertEqual(result,1); self.assertIsNone(self.reader.token)
        self.assertIn('UNCLASSIFIED_CHECK_FAILURE',out.getvalue()); self.assertNotIn('sensitive',out.getvalue())
        self.assertIn('observations.json',self.files); self.assertIn('snapshot.json',self.files)
        self.assertEqual((len(self.commands),len(self.requests)),(18,11))

if __name__=='__main__': unittest.main()
