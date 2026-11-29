"""Exact four-command claim and one metadata GET with fake IO only."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module
m=load('source_diag','tools/package8-managed-source-candidate-diagnostic.py')
fixtures=load('corrected_tests','tests/package8-corrected-update-integration.test.py')


class DiagnosticTests(unittest.TestCase):
    def setUp(self): fixtures.IntegrationTests.setUp(self)
    def actual(self,status=200,claimed=False,malformed=False):
        base=load('adapter','tools/package8-corrected-update-run.py').adapter()
        h=load('harness','tests/package8-sdk14-first-update-run.test.py')
        transport=h.FakeTransport(self.c,self.snap)
        requests=[]; saved=[]
        class Sink:
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def write(self,raw): saved.append(raw); return len(raw)
            def flush(self): pass
            def fileno(self): return 1
        class Connection:
            def __init__(inner,host,**kwargs): self.assertEqual(host,m.HOST)
            def request(inner,method,path,body,headers):
                requests.append((method,path,body)); self.assertEqual(path,m.PATH)
                self.assertNotIn('alt=media',path)
                self.assertEqual(headers['Authorization'],'Bearer '+'X'*32)
            def getresponse(inner): inner.status=status; return inner
            def getheader(inner,name,default): return default
            def read(inner,cap):
                self.assertEqual(status,200)
                return b'SENSITIVE invalid json' if malformed else json.dumps(m.EXPECTED).encode()
            def close(inner): pass
        def open_file(path,*args):
            if claimed and path.name.endswith('attempt.claim'): raise FileExistsError('SENSITIVE')
            return 1
        output=io.StringIO()
        with patch.object(h,'r',base),patch.object(h,'flow',self.flow),patch.object(h.f,'m',self.flow), \
             patch.object(base,'directory'),patch.object(m.os,'open',side_effect=open_file), \
             patch.object(m.os,'fdopen',return_value=Sink()),patch.object(m.os,'fsync'), \
             patch.object(m.os,'O_NOFOLLOW',0,create=True), \
             patch.object(m.http.client,'HTTPSConnection',Connection),contextlib.redirect_stdout(output):
            code=m.execute(base,self.flow,h.upload,transport)
        self.assertNotIn('SENSITIVE',output.getvalue()); self.assertNotIn('X'*32,output.getvalue())
        self.assertNotIn('Bearer',b''.join(saved).decode())
        return code,json.loads(output.getvalue().split('P8_MANAGED_SOURCE_CANDIDATE|')[1]),transport.commands,requests
    def test_actual_exact_metadata_match(self):
        code,result,commands,requests=self.actual()
        self.assertEqual(code,0); self.assertEqual(result['status'],'EXACT_MANAGED_SOURCE_METADATA_MATCH')
        self.assertEqual((len(commands),len(requests)),(4,1))
        for key in ('sourceContentsDownloaded','retryAllowed','preservationVerified','package8Complete','releaseReady',
                    'sourceIntegrityReverified','independentImageAttestationVerified','builderEffectiveAccessVerified',
                    'sourceReuseAuthorized','nextFunctionAuthorized','deploymentAuthorized'):
            self.assertIs(result[key],False)
    def test_fixed_http_statuses_never_read_error_body_or_retry(self):
        for status,label in ((400,'HTTP_BAD_REQUEST'),(401,'HTTP_UNAUTHORIZED'),(403,'HTTP_FORBIDDEN'),
                             (404,'HTTP_NOT_FOUND'),(410,'HTTP_GONE'),(500,'HTTP_OTHER')):
            with self.subTest(status=status):
                code,result,commands,requests=self.actual(status)
                self.assertEqual((code,result['status'],result['httpStatus']),(1,label,status))
                self.assertEqual((len(commands),len(requests)),(4,1))
    def test_claim_prevents_credentials_and_http(self):
        code,result,commands,requests=self.actual(claimed=True)
        self.assertEqual(code,1); self.assertEqual((commands,requests),([],[]))
    def test_malformed_success_metadata_fails_fixed(self):
        code,result,_,requests=self.actual(malformed=True)
        self.assertEqual((code,result['status'],result['stage']),(1,'STOP','METADATA_VALIDATE'))
        self.assertEqual(len(requests),1)
    def test_wrong_argument_denies_without_remote(self):
        with patch.object(m,'execute') as execute,contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(m.main(['--retry']),1)
        execute.assert_not_called()


    def test_candidate_strict_fields_and_source_identity_no_substitution(self):
        import copy
        self.assertEqual(m.EXPECTED['bucket'],'gcf-v2-sources-353920863212-us-central1')
        self.assertEqual(m.EXPECTED['name'],'createEmployeeLinkPendingV1/function-source.zip')
        self.assertEqual(m.EXPECTED['generation'],'1792517980861774')
        self.assertEqual(m.EXPECTED['size'],str(self.flow.plan.ZIP_SIZE))
        self.assertEqual(m.EXPECTED['md5Hash'],self.flow.plan.ZIP_MD5)
        for key in m.EXPECTED:
            for mutate in (lambda v:v.pop(key),lambda v:v.update({key:'wrong'}),lambda v:v.update({key:True})):
                value=copy.deepcopy(m.EXPECTED); mutate(value)
                with self.assertRaises(ValueError): m.candidate_metadata(value)
        value=dict(m.EXPECTED,extra='unexpected')
        with self.assertRaises(ValueError): m.candidate_metadata(value)
        with self.assertRaises(ValueError): m.candidate_metadata(self.snap['sourceMetadata'])
        value=dict(m.EXPECTED); m.candidate_metadata(value); self.assertEqual(value,m.EXPECTED)


if __name__=='__main__': unittest.main()
