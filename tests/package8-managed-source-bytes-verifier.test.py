"""Actual verifier with fake session/TLS/files. Source bytes never execute."""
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
m=load('bytes_verifier','tools/package8-managed-source-bytes-verifier.py')
fixtures=load('corrected_fixtures','tests/package8-corrected-update-integration.test.py')
PAYLOAD=(ROOT/'output/package8-script-policy-3139c79/source.zip').read_bytes()


class BytesTests(unittest.TestCase):
    def setUp(self): fixtures.IntegrationTests.setUp(self)
    def actual(self,metadata_status=200,bytes_status=200,payload=PAYLOAD,metadata=None,
               claimed=False,archive_exists=False,archive_write_fails=False):
        base=load('adapter','tools/package8-corrected-update-run.py').adapter()
        h=load('harness','tests/package8-sdk14-first-update-run.test.py')
        transport=h.FakeTransport(self.c,self.snap)
        requests=[]; files={}; opened=[]
        class Sink:
            def __init__(self,path): self.path=path
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def write(self,raw): files[self.path.name]=raw; return len(raw)
            def flush(self): pass
            def fileno(self): return 1
        class Connection:
            def __init__(inner,host,**kwargs): self.assertEqual(host,m.HOST)
            def request(inner,method,path,body,headers):
                self.assertEqual(method,'GET'); self.assertIsNone(body)
                self.assertEqual(path,m.PATH if not requests else m.CONTENT_PATH)
                self.assertEqual(headers['Authorization'],'Bearer '+'X'*32)
                inner.content=bool(requests); requests.append((method,path))
            def getresponse(inner): inner.status=bytes_status if inner.content else metadata_status; return inner
            def getheader(inner,name,default): return default
            def read(inner,cap):
                self.assertEqual(inner.status,200)
                self.assertEqual(cap,m.ZIP_SIZE+1 if inner.content else m.CAP+1)
                return payload if inner.content else json.dumps(m.EXPECTED if metadata is None else metadata).encode()
            def close(inner): pass
        def open_file(path,*args):
            opened.append(path)
            if claimed and path.name.endswith('attempt.claim'): raise FileExistsError('SENSITIVE')
            if archive_write_fails and path.name.endswith('source.zip'): raise OSError('SENSITIVE')
            return path
        def read_archive(path,size,sha):
            self.assertEqual((size,sha),(m.ZIP_SIZE,m.ZIP_SHA))
            m.verify_archive_bytes(files[path.name])
            return files[path.name]
        output=io.StringIO()
        with patch.object(h,'r',base),patch.object(h,'flow',self.flow),patch.object(h.f,'m',self.flow), \
             patch.object(base,'directory'),patch.object(base,'read_pinned',side_effect=read_archive), \
             patch.object(m.os,'open',side_effect=open_file), \
             patch.object(m.os,'fdopen',side_effect=lambda fd,*args:Sink(fd)),patch.object(m.os,'fsync'), \
             patch.object(m.os,'O_NOFOLLOW',0,create=True),patch.object(m.os.path,'lexists',return_value=archive_exists), \
             patch.object(m.http.client,'HTTPSConnection',Connection),contextlib.redirect_stdout(output):
            code=m.execute(base,self.flow,h.upload,transport)
        self.assertNotIn('SENSITIVE',output.getvalue()); self.assertNotIn('Bearer',output.getvalue())
        self.assertNotIn('X'*32,output.getvalue())
        return code,json.loads(output.getvalue().split('P8_MANAGED_ARCHIVE_BYTES|')[1]),transport.commands,requests,files,opened
    def test_exact_bytes_verified_and_preserved_without_execution_or_authorization(self):
        code,result,commands,requests,files,_=self.actual()
        self.assertEqual(code,0,result); self.assertEqual((len(commands),len(requests)),(4,2))
        self.assertTrue(result['candidateArchiveSha256Verified'])
        self.assertEqual(files[m.PREFIX+'source.zip'],PAYLOAD)
        for field in ('archiveExtracted','downloadedCodeExecuted','sourceIntegrityReverified',
                      'sourceReuseAuthorized','builderEffectiveAccessVerified','nextFunctionAuthorized',
                      'deploymentAuthorized','package8Complete','releaseReady','independentImageAttestationVerified'):
            self.assertIs(result[field],False,field)
    def test_hash_length_and_type_mismatch_never_persist_archive(self):
        for payload in (PAYLOAD[:-1],PAYLOAD+b'x',b'x'+PAYLOAD[1:]):
            code,result,_,requests,files,_=self.actual(payload=payload)
            self.assertEqual(code,1); self.assertEqual(len(requests),2)
            self.assertTrue(result['sourceContentsDownloaded'])
            self.assertFalse(result['candidateArchiveSha256Verified'])
            self.assertNotIn(m.PREFIX+'source.zip',files)
        for payload in (None,bytearray(PAYLOAD),'text'):
            with self.assertRaises(ValueError): m.verify_archive_bytes(payload)
    def test_metadata_mismatch_and_status_stop_before_contents(self):
        for kwargs in ({'metadata':dict(m.EXPECTED,generation='1')},{'metadata_status':404},{'metadata_status':403}):
            code,result,_,requests,files,_=self.actual(**kwargs)
            self.assertEqual(code,1); self.assertEqual(len(requests),1)
            self.assertFalse(result['sourceBytesRequestAttempted']); self.assertNotIn(m.PREFIX+'source.zip',files)
    def test_content_http_failure_no_error_body_read_or_retry(self):
        code,result,_,requests,files,_=self.actual(bytes_status=403)
        self.assertEqual((code,result['status'],result['sourceBytesHttpStatus']),(1,'HTTP_FORBIDDEN',403))
        self.assertEqual(len(requests),2); self.assertNotIn(m.PREFIX+'source.zip',files)
    def test_existing_claim_or_archive_prevents_all_remote_activity(self):
        for kwargs in ({'claimed':True},{'archive_exists':True}):
            code,_,commands,requests,_,_=self.actual(**kwargs)
            self.assertEqual((code,commands,requests),(1,[],[]))
    def test_archive_evidence_failure_does_not_credit_hash_pass(self):
        code,result,_,_,files,_=self.actual(archive_write_fails=True)
        self.assertEqual(code,1); self.assertFalse(result['candidateArchiveSha256Verified'])
        self.assertNotIn(m.PREFIX+'source.zip',files)


if __name__=='__main__': unittest.main()
