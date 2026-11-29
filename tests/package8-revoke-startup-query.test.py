"""Focused successor tests only; saved binding and one POST, no metadata rereads."""
import contextlib,copy,hashlib,importlib.util,io,json,types,unittest
from pathlib import Path
from unittest.mock import patch
REPO=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,REPO/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
m=load('revised_query','tools/package8-revoke-startup-query.py')
cases=load('startup_cases','tests/package8-revoke-startup-diagnostic.test.py')

class RevisedTests(unittest.TestCase):
    def setUp(self):
        self.h=cases.StartupTests('test_exact_failed_revision_filter_limit_and_fixed_classifier')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.s=cases.m; self.raw=(REPO/'tools/package8-revoke-startup-diagnostic.py').read_bytes()
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(),m.STARTUP_PIN)
        self.binding=self.h.binding(); self.logs=copy.deepcopy(self.h.logs)
        self.status=200; self.closed=0; self.reads=0; self.requests=[]
        owner=self
        class Connection:
            def __init__(self,host,**kw):
                owner.assertEqual(host,'logging.googleapis.com'); owner.assertEqual(kw['timeout'],30)
            def request(self,method,path,body,headers):
                owner.assertEqual((method,path),('POST','/v2/entries:list'))
                owner.assertEqual(json.loads(body),m.revised_query(owner.s,owner.binding))
                owner.requests.append((method,path))
            def getresponse(self): self.status=owner.status; return self
            def getheader(self,name,default): return default
            def read(self,cap): owner.reads+=1; return json.dumps(owner.logs).encode()
            def close(self): owner.closed+=1
        p=patch.object(m.http.client,'HTTPSConnection',Connection); p.start(); self.addCleanup(p.stop)

    def test_only_severity_scope_changes_and_system_signatures_tighten(self):
        original=self.s.query(self.binding); result=m.revised_query(self.s,self.binding)
        self.assertIn('severity>=ERROR',original['filter']); self.assertNotIn('severity',result['filter'])
        for line in original['filter'].splitlines()[:-1]:
            if line!='severity>=ERROR': self.assertIn(line,result['filter'])
        self.assertIn(m.SYSTEM_SIGNATURE,result['filter']); self.assertEqual(result['pageSize'],10)
        self.assertNotIn('pageToken',result); self.assertIn('NOT httpRequest:*',result['filter'])
        self.assertIn(self.s.STARTUP_SIGNATURE,result['filter'])

    def test_lower_and_unlabelled_severities_still_reject_other_revision_app_or_access_records(self):
        check=m.classifier(self.s,self.raw)
        for severity in (None,'DEFAULT','DEBUG','INFO','NOTICE','WARNING','ERROR'):
            logs=copy.deepcopy(self.logs)
            if severity is None: logs['entries'][0].pop('severity')
            else: logs['entries'][0]['severity']=severity
            result=check(logs,self.binding)
            self.assertEqual(result['categories'],['MISSING_MODULE_REPORTED'])
            self.assertFalse(result['releaseReady'])
        for mutate in (lambda v:v['entries'][0]['resource']['labels'].update(revision_name='foreign'),
            lambda v:v['entries'][0].update(httpRequest={}),lambda v:v['entries'][0].update(textPayload='employee sensitive record'),
            lambda v:v['entries'][0].update(logName='projects/p/logs/requests'),lambda v:v.update(entries=v['entries']*11)):
            logs=copy.deepcopy(self.logs); mutate(logs)
            with self.assertRaises(ValueError): check(logs,self.binding)
        with self.assertRaises(ValueError): m.classifier(self.s,self.raw+b'changed')

    def test_actual_session_and_one_query_no_metadata_or_second_request(self):
        self.h.reader=m.reader_class(cases.base,self.s)(self.h.backend,cases.context)
        self.h.reader.session(); logs=self.h.reader.query_once(self.binding)
        self.assertEqual(m.classifier(self.s,self.raw)(logs,self.binding)['entries'],1)
        self.assertEqual((self.h.reader.cli,self.h.reader.http,len(self.requests),self.closed),(4,1,1,1))
        with self.assertRaises(ValueError): self.h.reader.query_once(self.binding)
        self.assertEqual(len(self.requests),1)

    def test_error_body_unread_closed_without_retry(self):
        self.h.reader=m.reader_class(cases.base,self.s)(self.h.backend,cases.context)
        self.h.reader.session(); self.status=403
        with self.assertRaises(ValueError): self.h.reader.query_once(self.binding)
        self.assertEqual((self.reads,self.closed,len(self.requests)),(0,1,1))

    def test_actual_main_uses_saved_pins_binding_and_clears_token_after_query(self):
        raw=(REPO/'tools/package8-revoke-startup-query.py').read_bytes(); sha=hashlib.sha256(raw).hexdigest()
        files={self.s.PRIOR/'observation.json':self.h.operation,
            self.s.CAPSULE/'patch-attempt.json':self.h.patch,self.s.CAPSULE/'preflight.json':self.h.prepared,
            m.PREVIOUS/'function.json':self.h.function,m.PREVIOUS/'service.json':self.h.service,
            m.PREVIOUS/'input-pins.json':{'operationObservationSha256':self.s.OBS_SHA,
                'patchAttemptSha256':hashlib.sha256(self.s.canonical(self.h.patch)).hexdigest(),
                'preflightSha256':hashlib.sha256(self.s.canonical(self.h.prepared)).hexdigest()}}
        def read(path,pin=None):
            self.assertIn(path,files)
            if path==m.PREVIOUS/'function.json': self.assertEqual(pin,m.INPUTS['function.json'])
            if path==m.PREVIOUS/'service.json': self.assertEqual(pin,m.INPUTS['service.json'])
            return self.s.canonical(files[path])
        records={}; readers=[]; original=m.reader_class
        def factory(*args):
            Real=original(*args)
            class Actual(Real):
                def __init__(inner,*a):
                    super().__init__(*a); self.h.reader=inner; readers.append(inner)
                    self.assertIn('attempt.claim',records)
            return Actual
        def save(module,name,value):
            if name in records: raise FileExistsError('sensitive')
            records[name]=copy.deepcopy(value)
        for p in (patch.object(m,'__file__',str(m.ROOT/'diagnostic.py')),patch.object(m,'checked',return_value=raw),
            patch.object(m,'startup',return_value=(self.s,self.raw)),patch.object(self.s,'directory'),
            patch.object(self.s,'read',read),patch.object(self.s,'dependencies',return_value=(cases.base,self.h.backend,cases.context)),
            patch.object(m,'save',save),patch.object(m,'reader_class',factory)):
            p.start(); self.addCleanup(p.stop)
        out=io.StringIO()
        with contextlib.redirect_stdout(out): code=m.main(['--sha256',sha])
        self.assertEqual(code,0); self.assertEqual((len(self.h.commands),len(self.requests)),(4,1))
        self.assertEqual(set(records),{'attempt.claim','binding.json','startup.json','result.json'})
        self.assertIsNone(readers[-1].token); self.assertIn('METADATA_GET=0',out.getvalue())
        self.assertNotIn('Error: Cannot find',out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()): self.assertEqual(m.main(['--sha256',sha]),1)
        self.assertEqual((len(self.h.commands),len(self.requests)),(4,1))

if __name__=='__main__': unittest.main()
