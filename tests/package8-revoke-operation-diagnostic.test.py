"""Focused offline actual diagnostic/HTTP/session orchestration tests."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

REPO=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('revoke_diag',REPO/'tools/package8-revoke-operation-diagnostic.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.saved={'name':'projects/pal-safety-hub-staging/locations/us-central1/operations/exact-one',
                    'done':True,'failed':True,'errorCode':3}
        self.observed={'name':self.saved['name'],'done':True,'metadata':{
            '@type':'type.googleapis.com/google.cloud.functions.v2.OperationMetadata','target':m.TARGET,
            'verb':'update','apiVersion':'v2'},'error':{'code':3,'message':'Container failed to start and failed to listen'}}
        self.commands=[]; self.requests=[]; self.closed=0; self.body_reads=0; self.status=200; self.oversize=False
        self.context=self.load_local('tools/package8-sdk14-build-context.py')
        self.backend=types.SimpleNamespace(command=self.command)
        owner=self
        class Connection:
            def __init__(self,host,**kw):
                owner.assertEqual(host,'cloudfunctions.googleapis.com'); owner.assertEqual(kw['timeout'],30)
            def request(self,method,path,headers):
                owner.assertEqual(method,'GET'); owner.assertEqual(path,'/v2/'+owner.saved['name'])
                owner.assertEqual(headers,{'Authorization':'Bearer '+'X'*32,'Accept-Encoding':'identity'})
                owner.requests.append((method,path))
            def getresponse(self): self.status=owner.status; return self
            def getheader(self,name,default): return default
            def read(self,cap):
                owner.body_reads+=1; owner.assertEqual(cap,m.CAP+1)
                return b'X'*(m.CAP+1) if owner.oversize else json.dumps(owner.observed).encode()
            def close(self): owner.closed+=1
        p=patch.object(m.http.client,'HTTPSConnection',Connection); p.start(); self.addCleanup(p.stop)

    def load_local(self,path):
        raw=(REPO/path).read_bytes(); ns=types.ModuleType(path); ns.__file__=str(REPO/path)
        exec(compile(raw,str(REPO/path),'exec'),ns.__dict__); return ns

    def command(self,args,cap):
        index=len(self.commands); self.commands.append(args)
        self.assertEqual(args,self.reader.commands[index]); self.assertLessEqual(cap,m.CAP)
        return [(m.ACCOUNT+'\n').encode(),json.dumps({'core':{'account':m.ACCOUNT,'project':m.PROJECT}}).encode(),
                json.dumps({'projectId':m.PROJECT,'projectNumber':'353920863212','lifecycleState':'ACTIVE'}).encode(),
                b'X'*32+b'\n'][index]

    def reader_ready(self):
        self.reader=m.Reader(self.backend,self.context); self.reader.session(); return self.reader

    def test_actual_session_one_exact_get_and_classification_never_mutates(self):
        r=self.reader_ready(); original=copy.deepcopy(self.observed)
        result=m.classify(r.get(self.saved),self.saved)
        self.assertEqual(result['reason'],'CONTAINER_START_REPORTED')
        self.assertEqual((r.cli,r.http,len(self.commands),self.closed),(4,1,4,1))
        self.assertEqual(self.observed,original); self.assertFalse(result['rootCauseIndependentlyVerified'])
        with self.assertRaises(ValueError): r.get(self.saved)
        self.assertEqual(len(self.requests),1)

    def test_wrong_account_context_or_saved_identity_stops_before_get(self):
        r=m.Reader(types.SimpleNamespace(command=lambda *a:b'wrong-account\n'),self.context)
        with self.assertRaises(ValueError): r.session()
        self.assertEqual((r.cli,r.http),(1,0)); self.assertIsNone(r.token)
        r=self.reader_ready()
        for change in ({'name':'https://foreign'}, {'done':False},{'errorCode':True},{'build':'extra'}):
            saved={**self.saved,**change}
            with self.assertRaises(ValueError): r.get(saved)
        self.assertEqual(self.requests,[])

    def test_error_body_never_read_and_oversize_closes_without_retry(self):
        r=self.reader_ready(); self.status=403
        with self.assertRaises(ValueError): r.get(self.saved)
        self.assertEqual((self.body_reads,self.closed,len(self.requests)),(0,1,1))
        with self.assertRaises(ValueError): r.get(self.saved)

    def test_fixed_classifier_suppresses_sensitive_text_and_rejects_foreign_response(self):
        for message,reason in (
            ('source access denied','SOURCE_ACCESS_REPORTED'),('build permission missing','BUILD_ACCESS_REPORTED'),
            ('minimum instance invalid','SCALING_ARGUMENT_REPORTED'),('entry point missing','ENTRY_POINT_REPORTED'),
            ('environment variable invalid','ENVIRONMENT_ARGUMENT_REPORTED'),('build failed','BUILD_FAILURE_REPORTED'),
            ('entrypoint and health check','MULTIPLE_CATEGORIES'),
            ('sensitive email@private.invalid /path token XYZ','UNCLASSIFIED_PROVIDER_ERROR')):
            value=copy.deepcopy(self.observed); value['error']['message']=message
            result=m.classify(value,self.saved); self.assertEqual(result['reason'],reason)
            self.assertNotIn('email@',json.dumps(result)); self.assertNotIn('token',json.dumps(result))
        for mutate in (lambda v:v['metadata'].update(target='foreign'),lambda v:v.update(name='foreign'),
                       lambda v:v['error'].update(code=True),lambda v:v.update(done=False)):
            value=copy.deepcopy(self.observed); mutate(value)
            with self.assertRaises(ValueError): m.classify(value,self.saved)

    def test_actual_main_fixed_outputs_saved_evidence_claim_and_token_finally(self):
        raw=(REPO/'tools/package8-revoke-operation-diagnostic.py').read_bytes(); sha=hashlib.sha256(raw).hexdigest()
        records={}; readers=[]
        original_reader=m.Reader
        def reader(*args):
            self.reader=original_reader(*args); readers.append(self.reader); return self.reader
        def read(path,pin=None):
            if path==m.ROOT/'diagnostic.py': self.assertEqual(pin,sha); return raw
            self.assertEqual(path,m.CAPSULE/'operation-024.json'); self.assertEqual(pin,m.OP_SHA)
            return json.dumps(self.saved).encode()
        def definition(path,pin):
            data=(REPO/'tools'/path.name).read_bytes(); self.assertEqual(hashlib.sha256(data).hexdigest(),pin)
            return self.backend if path.name=='package8-disabled-readback-diagnostic.py' else self.context
        def save(name,value):
            if name in records: raise FileExistsError('sensitive failure')
            records[name]=copy.deepcopy(value)
        for patcher in (patch.object(m,'__file__',str(m.ROOT/'diagnostic.py')),patch.object(m,'read',read),
                        patch.object(m,'directory'),patch.object(m,'definition',definition),
                        patch.object(m,'save',save),patch.object(m,'Reader',reader)):
            patcher.start(); self.addCleanup(patcher.stop)
        out=io.StringIO()
        with contextlib.redirect_stdout(out): code=m.main(['--sha256',sha])
        self.assertEqual(code,0); self.assertEqual(set(records),{'attempt.claim','observation.json','result.json'})
        self.assertEqual((len(self.commands),len(self.requests)),(4,1)); self.assertIsNone(readers[-1].token)
        self.assertIn('CLI=4|HTTP=1',out.getvalue()); self.assertNotIn('Bearer',out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()): self.assertEqual(m.main(['--sha256',sha]),1)
        self.assertEqual((len(self.commands),len(self.requests)),(4,1))

if __name__=='__main__': unittest.main()
