"""Actual read-only startup flow with synthetic metadata/TLS/private files."""
import contextlib,copy,hashlib,importlib.util,io,json,types,unittest
from pathlib import Path
from unittest.mock import patch

REPO=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,REPO/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
m=load('startup','tools/package8-revoke-startup-diagnostic.py')
base=load('operation','tools/package8-revoke-operation-diagnostic.py')
context=load('context','tools/package8-sdk14-build-context.py')

class StartupTests(unittest.TestCase):
    def setUp(self):
        self.revision='revokeemployeelinkv1-00002-abc'; full=m.SERVICE+'/revisions/'+self.revision
        self.function={'name':m.TARGET,'state':'FAILED','updateTime':'2026-10-22T22:00:00Z',
            'buildConfig':{'runtime':'nodejs22','entryPoint':'revokeEmployeeLinkV1'},
            'serviceConfig':{'service':m.SERVICE,'revision':self.revision}}
        self.service={'name':m.SERVICE,'updateTime':'2026-10-22T22:00:00Z','latestCreatedRevision':full,
            'latestReadyRevision':m.SERVICE+'/revisions/revokeemployeelinkv1-00001-old',
            'terminalCondition':{'state':'CONDITION_FAILED'},'conditions':[]}
        self.body={'name':m.TARGET,'buildConfig':{'entryPoint':'revokeEmployeeLinkV1'}}
        self.prepared={'request':{'target':'revokeEmployeeLinkV1','body':self.body}}
        self.patch={'function':m.TARGET,'started':'2026-10-22T21:55:00Z','bodySha256':hashlib.sha256(m.canonical(self.body)).hexdigest()}
        self.saved={'name':'projects/pal-safety-hub-staging/locations/us-central1/operations/exact-one','done':True,'failed':True,'errorCode':3}
        self.operation={'name':self.saved['name'],'done':True,'metadata':{
            '@type':'type.googleapis.com/google.cloud.functions.v2.OperationMetadata','target':m.TARGET,'verb':'update','apiVersion':'v2',
            'endTime':'2026-10-22T22:01:00Z'},'error':{'code':3,'message':"Container failed to start. Revision '"+self.revision+"' port environment variable."}}
        self.logs={'entries':[{'logName':m.LOG_NAMES[1],'severity':'ERROR','timestamp':'2026-10-22T21:58:00Z',
            'resource':{'type':'cloud_run_revision','labels':{'project_id':m.PROJECT,'location':'us-central1',
                'service_name':'revokeemployeelinkv1','revision_name':self.revision}},
            'textPayload':"Error: Cannot find module './employee-link-service'"}]}
        self.commands=[]; self.requests=[]; self.closed=0; self.reads=0; self.status=200; self.oversize=False
        self.backend=types.SimpleNamespace(command=self.command)
        owner=self
        class Connection:
            def __init__(self,host,**kw): self.host=host; owner.assertEqual(kw['timeout'],30)
            def request(self,method,path,body,headers):
                owner.assertEqual(headers['Authorization'],'Bearer '+'X'*32)
                owner.requests.append((self.host,method,path,body))
                self.value=[owner.function,owner.service,owner.logs][len(owner.requests)-1]
            def getresponse(self): self.status=owner.status; return self
            def getheader(self,name,default): return default
            def read(self,cap):
                owner.reads+=1; owner.assertEqual(cap,m.CAP+1)
                return b'X'*(m.CAP+1) if owner.oversize else json.dumps(self.value).encode()
            def close(self): owner.closed+=1
        p=patch.object(m.http.client,'HTTPSConnection',Connection); p.start(); self.addCleanup(p.stop)

    def command(self,args,cap):
        index=len(self.commands); self.commands.append(args)
        self.assertEqual(args,self.reader.commands[index])
        return [(base.ACCOUNT+'\n').encode(),json.dumps({'core':{'account':base.ACCOUNT,'project':m.PROJECT}}).encode(),
            json.dumps({'projectId':m.PROJECT,'projectNumber':'353920863212','lifecycleState':'ACTIVE'}).encode(),b'X'*32+b'\n'][index]

    def binding(self): return m.bind(self.function,self.service,self.operation,m.window(self.patch,self.prepared,self.operation))

    def test_exact_failed_revision_filter_limit_and_fixed_classifier(self):
        binding=self.binding(); request=m.query(binding)
        self.assertEqual(request['pageSize'],10); self.assertEqual(request['resourceNames'],['projects/'+m.PROJECT])
        self.assertNotIn('pageToken',request); self.assertIn('NOT httpRequest:*',request['filter'])
        self.assertIn('resource.labels.revision_name="'+self.revision+'"',request['filter'])
        self.assertNotIn('run.googleapis.com%2Frequests',request['filter'])
        result=m.classify(self.logs,binding)
        self.assertEqual(result['categories'],['MISSING_MODULE_REPORTED'])
        self.assertEqual(result['allowlistedMissingModules'],['./employee-link-service'])
        self.assertFalse(result['rootCauseIndependentlyVerified']); self.assertFalse(result['releaseReady'])

    def test_binding_rejects_foreign_ready_changed_revision_or_outside_attempt(self):
        for mutate in (lambda f,s,o:s.update(name=m.SERVICE+'other'),
            lambda f,s,o:s.update(latestCreatedRevision=s['latestReadyRevision']),
            lambda f,s,o:s['terminalCondition'].update(state='CONDITION_SUCCEEDED'),
            lambda f,s,o:s.update(updateTime='2026-10-21T22:00:00Z'),
            lambda f,s,o:s.update(latestCreatedRevision=m.SERVICE+'/revisions/revokeemployeelinkv1-00003-new'),
            lambda f,s,o:f['buildConfig'].update(entryPoint='approveEmployeeLinkV1')):
            f,s,o=copy.deepcopy((self.function,self.service,self.operation)); mutate(f,s,o)
            with self.assertRaises(ValueError): m.bind(f,s,o,m.window(self.patch,self.prepared,o))
        s=copy.deepcopy(self.service); s['name']=s['name'].replace(m.PROJECT,'353920863212')
        s['latestCreatedRevision']=s['latestCreatedRevision'].replace(m.PROJECT,'353920863212')
        self.assertEqual(m.bind(self.function,s,self.operation,m.window(self.patch,self.prepared,self.operation))['revision'],self.revision)

    def test_records_foreign_access_log_more_than_ten_and_unmatched_stderr_reject(self):
        for mutate in (lambda v:v['entries'][0]['resource']['labels'].update(revision_name='foreign'),
            lambda v:v['entries'][0].update(logName='projects/'+m.PROJECT+'/logs/run.googleapis.com%2Frequests'),
            lambda v:v['entries'][0].update(httpRequest={'requestUrl':'sensitive'}),
            lambda v:v['entries'][0].update(textPayload='application user record sensitive'),
            lambda v:v.update(entries=v['entries']*11)):
            logs=copy.deepcopy(self.logs); mutate(logs)
            with self.assertRaises(ValueError): m.classify(logs,self.binding())
        logs=copy.deepcopy(self.logs); logs['entries'][0]['textPayload']="Cannot find module 'sensitive-user@example.invalid'"
        result=m.classify(logs,self.binding()); self.assertEqual(result['allowlistedMissingModules'],[])
        self.assertNotIn('sensitive',json.dumps(result))

    def test_actual_four_commands_two_gets_one_readonly_post_and_no_repeat(self):
        self.reader=m.reader_class(base)(self.backend,context); self.reader.session()
        f=self.reader.exchange('FUNCTION'); s=self.reader.exchange('SERVICE')
        b=m.bind(f,s,self.operation,m.window(self.patch,self.prepared,self.operation))
        logs=self.reader.exchange('LOGS',b); self.assertEqual(m.classify(logs,b)['entries'],1)
        self.assertEqual((self.reader.cli,self.reader.http,len(self.requests),self.closed),(4,3,3,3))
        self.assertEqual([r[1] for r in self.requests],['GET','GET','POST'])
        self.assertEqual(self.requests[-1][0:3],('logging.googleapis.com','POST','/v2/entries:list'))
        self.assertEqual(json.loads(self.requests[-1][3]),m.query(b))
        with self.assertRaises(ValueError): self.reader.exchange('LOGS',b)

    def test_http_error_and_oversize_stop_without_body_disclosure_or_retry(self):
        self.reader=m.reader_class(base)(self.backend,context); self.reader.session(); self.status=403
        with self.assertRaises(ValueError): self.reader.exchange('FUNCTION')
        self.assertEqual((self.reader.http,self.reads,self.closed),(1,0,1))
        with self.assertRaises(ValueError): self.reader.exchange('FUNCTION')

    def test_actual_main_claim_before_credentials_saved_evidence_and_token_finally(self):
        raw=(REPO/'tools/package8-revoke-startup-diagnostic.py').read_bytes(); sha=hashlib.sha256(raw).hexdigest()
        records={}; readers=[]; original=m.reader_class
        def factory(base_module):
            Real=original(base_module)
            class Actual(Real):
                def __init__(inner,*args):
                    super().__init__(*args); self.reader=inner; readers.append(inner)
                    self.assertIn('attempt.claim',records)
            return Actual
        def read(path,pin=None):
            if path==m.ROOT/'diagnostic.py': self.assertEqual(pin,sha); return raw
            if path==m.PRIOR/'observation.json': self.assertEqual(pin,m.OBS_SHA); return m.canonical(self.operation)
            if path==m.CAPSULE/'operation-024.json': self.assertEqual(pin,m.OP_SHA); return m.canonical(self.saved)
            if path==m.CAPSULE/'patch-attempt.json': return m.canonical(self.patch)
            self.assertEqual(path,m.CAPSULE/'preflight.json'); return m.canonical(self.prepared)
        def save(name,value):
            if name in records: raise FileExistsError('sensitive')
            records[name]=copy.deepcopy(value)
        for p in (patch.object(m,'__file__',str(m.ROOT/'diagnostic.py')),patch.object(m,'directory'),
            patch.object(m,'read',read),patch.object(m,'dependencies',return_value=(base,self.backend,context)),
            patch.object(m,'save',save),patch.object(m,'reader_class',factory)):
            p.start(); self.addCleanup(p.stop)
        out=io.StringIO()
        with contextlib.redirect_stdout(out): code=m.main(['--sha256',sha])
        self.assertEqual(code,0); self.assertEqual((len(self.commands),len(self.requests)),(4,3))
        self.assertEqual(set(records),{'attempt.claim','input-pins.json','function.json','service.json','startup.json','result.json'})
        self.assertIsNone(readers[-1].token); self.assertIn('CLI=4|HTTP=3',out.getvalue())
        self.assertNotIn('Error: Cannot find',out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()): self.assertEqual(m.main(['--sha256',sha]),1)
        self.assertEqual((len(self.commands),len(self.requests)),(4,3))

if __name__=='__main__': unittest.main()
