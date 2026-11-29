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
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
m=load('reader','tools/package8-corrected-readback.py')
fixtures=load('integration_tests','tests/package8-corrected-update-integration.test.py')


class ReadbackTests(unittest.TestCase):
    def setUp(self): fixtures.IntegrationTests.setUp(self)

    def run_case(self,status=200,claim_failure=False):
        runner=load('runner','tools/package8-corrected-update-run.py'); base=runner.adapter()
        h=load('harness','tests/package8-sdk14-first-update-run.test.py')
        transport=h.FakeTransport(self.c,self.snap); transport.updated=True
        saved=[]; requests=[]
        class Sink:
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def write(self,raw): saved.append(raw); return len(raw)
            def flush(self): pass
            def fileno(self): return 1
        class Connection:
            def __init__(self,host,**kwargs): self.host=host
            def request(self,method,path,body,headers):
                requests.append((method,self.host,path)); self.path=path
                _,self.raw=transport.http_once(self.host,path,body,headers,method)
            def getresponse(self):
                response=self
                response.status=status if '/revisions/' in self.path else 200
                return response
            def read(self,cap): return self.raw
            def close(self): pass
        def read(path):
            if path.name=='preflight.json':
                return json.dumps({'before':self.c['request']['before'],'body':self.c['request']['body'],'mask':self.c['request']['mask']}).encode()
            if path.name=='patch-attempt.json':
                return json.dumps({'function':self.flow.plan.FUNCTION,'requestSha256':self.flow.plan.digest(self.c['request']['body']),'started':self.c['started']}).encode()
            return json.dumps({'name':m.OP,'done':True,'failed':False}).encode()
        def open_file(*args):
            if claim_failure: raise FileExistsError('SENSITIVE')
            return 1
        out=io.StringIO()
        with patch.object(h,'r',base),patch.object(h,'flow',self.flow),patch.object(h.f,'m',self.flow), \
             patch.object(base,'directory'),patch.object(m,'read_private',side_effect=read), \
             patch.object(m.os,'open',side_effect=open_file),patch.object(m.os,'fdopen',return_value=Sink()), \
             patch.object(m.os,'O_NOFOLLOW',0,create=True), \
             patch.object(m.os,'fsync'),patch.object(m.http.client,'HTTPSConnection',Connection), \
             contextlib.redirect_stdout(out):
            code=m.execute(base,self.flow,h.upload,transport,fixtures.PAYLOAD)
        self.assertNotIn('SENSITIVE',out.getvalue())
        self.assertTrue(all(method=='GET' for method,_,_ in requests))
        self.assertNotIn('Bearer',b''.join(saved).decode())
        return code,json.loads(out.getvalue().split('P8_READONLY_VERIFY|')[1]),requests,transport.commands

    def test_success_actual_collector_and_chain_without_patch(self):
        code,result,requests,commands=self.run_case()
        self.assertEqual(code,0,result); self.assertEqual(len(commands),4)
        self.assertEqual(len(requests),6)
        self.assertFalse(result['buildPerformed']); self.assertFalse(result['protectedInventoryRechecked'])

    def test_revision_http_failure_is_fixed_bounded_no_followup(self):
        code,result,requests,_=self.run_case(status=403)
        self.assertEqual(code,1); self.assertEqual(result['reason'],'HTTP_STATUS')
        self.assertEqual(result['http'][-1]['httpStatus'],403)
        self.assertEqual(len(requests),5)

    def test_consumed_claim_prevents_all_remote_activity(self):
        code,result,requests,commands=self.run_case(claim_failure=True)
        self.assertEqual(code,1); self.assertEqual(requests,[]); self.assertEqual(commands,[])


if __name__=='__main__': unittest.main()
