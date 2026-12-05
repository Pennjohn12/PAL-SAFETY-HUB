"""Focused actual one-GET configuration diagnosis; synthetic metadata only."""
import contextlib,copy,hashlib,importlib.util,io,json,types,unittest
from pathlib import Path
from unittest.mock import patch
REPO=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,REPO/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
m=load('revision_diag','tools/package8-revoke-revision-diagnostic.py')
cases=load('revision_cases','tests/package8-revoke-startup-diagnostic.test.py')

class RevisionTests(unittest.TestCase):
    def setUp(self):
        self.h=cases.StartupTests('test_exact_failed_revision_filter_limit_and_fixed_classifier')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.s=cases.m; self.revision=self.h.service['latestCreatedRevision']
        self.expected={'serviceAccountEmail':'runtime@pal-safety-hub-staging.iam.gserviceaccount.com',
            'timeoutSeconds':30,'maxInstanceRequestConcurrency':1,'maxInstanceCount':1,'minInstanceCount':0,
            'availableMemory':'256Mi','availableCpu':'1','environmentVariables':{
                'FUNCTION_TARGET':'revokeEmployeeLinkV1','PAL_EMPLOYEE_LINK_ACTIVATION_MODE':'disabled','GCLOUD_PROJECT':self.s.PROJECT}}
        self.observed={'name':self.revision,'service':'revokeemployeelinkv1','serviceAccount':self.expected['serviceAccountEmail'],
            'timeout':'30s','maxInstanceRequestConcurrency':1,'scaling':{'maxInstanceCount':1},'containers':[{
                'image':'us-central1-docker.pkg.dev/pal-safety-hub-staging/pal-p8-build-artifacts/pal--safety--hub--staging__us--central1__revoke_employee_link_v1@sha256:'+'a'*64,
                'ports':[{'containerPort':8080}],'env':[{'name':k,'value':v} for k,v in self.expected['environmentVariables'].items()],
                'resources':{'limits':{'memory':'256Mi','cpu':'1'}},'startupProbe':{'tcpSocket':{'port':8080}}}],
            'conditions':[{'type':'Ready','state':'CONDITION_FAILED','revisionReason':'HEALTH_CHECK_CONTAINER_ERROR',
                'message':'Container failed to start and listen on port'}]}
        self.requests=[]; self.closed=0; self.reads=0; self.status=200
        owner=self
        class Connection:
            def __init__(self,host,**kw): owner.assertEqual(host,'run.googleapis.com'); owner.assertEqual(kw['timeout'],30)
            def request(self,method,path,headers):
                owner.assertEqual(method,'GET'); owner.assertTrue(path.startswith('/v2/'+owner.revision+'?fields='))
                owner.requests.append((method,path))
            def getresponse(self): self.status=owner.status; return self
            def getheader(self,name,default): return default
            def read(self,cap): owner.reads+=1; return json.dumps(owner.observed).encode()
            def close(self): owner.closed+=1
        p=patch.object(m.http.client,'HTTPSConnection',Connection); p.start(); self.addCleanup(p.stop)

    def test_matching_config_does_not_make_failed_revision_accepted(self):
        original=copy.deepcopy(self.observed)
        result=m.classify(self.s,self.revision,self.expected,self.observed)
        self.assertTrue(result['reviewedConfigurationMatches'])
        self.assertEqual(result['readyState'],'CONDITION_FAILED')
        self.assertEqual(result['conditionReasons'],['HEALTH_CHECK_CONTAINER_ERROR'])
        self.assertFalse(result['releaseReady']); self.assertFalse(result['imageAttestationVerified'])
        self.assertEqual(self.observed,original)

    def test_configuration_differences_are_reported_not_silently_accepted(self):
        changes=(('runtimeIdentity',lambda v:v.update(serviceAccount='other')),
            ('timeout',lambda v:v.update(timeout='60s')),('concurrency',lambda v:v.update(maxInstanceRequestConcurrency=2)),
            ('maximum',lambda v:v['scaling'].update(maxInstanceCount=5)),
            ('memory',lambda v:v['containers'][0]['resources']['limits'].update(memory='128Mi')),
            ('functionTarget',lambda v:v['containers'][0]['env'][0].update(value='approveEmployeeLinkV1')),
            ('activationDisabled',lambda v:v['containers'][0]['env'][1].update(value='enabled')),
            ('targetImageRepository',lambda v:v['containers'][0].update(image='foreign')),
            ('port8080',lambda v:v['containers'][0]['ports'][0].update(containerPort=8081)))
        for key,change in changes:
            value=copy.deepcopy(self.observed); change(value); result=m.classify(self.s,self.revision,self.expected,value)
            self.assertFalse(result['checks'][key],key); self.assertFalse(result['reviewedConfigurationMatches'])
        wrong=copy.deepcopy(self.observed); wrong['name']=wrong['name'].replace('pal-safety-hub-staging','foreign')
        with self.assertRaises(ValueError): m.classify(self.s,self.revision,self.expected,wrong)

    def test_sensitive_conditions_commands_values_never_escape_fixed_projection(self):
        value=copy.deepcopy(self.observed)
        value['conditions'][0].update(revisionReason='sensitive-user@example.invalid',message='private token path')
        value['containers'][0].update(command=['sensitive command'],args=['private token'])
        result=m.classify(self.s,self.revision,self.expected,value)
        self.assertEqual(result['conditionReasons'],['OTHER_REASON_PRESENT'])
        self.assertNotIn('sensitive',json.dumps(result)); self.assertNotIn('private token',json.dumps(result))
        self.assertTrue(result['diagnostic']['commandOverridePresent'])

    def test_http_error_unread_and_exact_target_scope_without_repeat(self):
        reader=m.reader_class(cases.base,self.s)(self.h.backend,cases.context)
        reader.cli=4; reader.token='X'*32; self.status=403
        with self.assertRaises(ValueError): reader.revision_once(self.revision.replace('pal-safety-hub-staging','foreign'))
        self.assertEqual(self.requests,[])
        with self.assertRaises(ValueError): reader.revision_once(self.revision)
        self.assertEqual((reader.http,self.reads,self.closed),(1,0,1))
        with self.assertRaises(ValueError): reader.revision_once(self.revision)

    def test_actual_main_four_session_checks_one_get_claim_and_token_finally(self):
        raw=(REPO/'tools/package8-revoke-revision-diagnostic.py').read_bytes(); sha=hashlib.sha256(raw).hexdigest()
        records={}; readers=[]; original=m.reader_class
        q=types.SimpleNamespace(checked=lambda p,pin:self.assertEqual((p,pin),(m.ROOT/'diagnostic.py',sha)))
        def factory(*args):
            Real=original(*args)
            class Actual(Real):
                def __init__(inner,*a):
                    super().__init__(*a); self.h.reader=inner; readers.append(inner); self.assertIn('attempt.claim',records)
            return Actual
        def save(module,name,value):
            if name in records: raise FileExistsError('sensitive')
            records[name]=copy.deepcopy(value)
        for p in (patch.object(m,'__file__',str(m.ROOT/'diagnostic.py')),patch.object(m,'dependencies',return_value=(q,self.s)),
            patch.object(self.s,'directory'),patch.object(m,'inputs',return_value=(self.revision,self.expected,self.h.binding())),
            patch.object(self.s,'dependencies',return_value=(cases.base,self.h.backend,cases.context)),
            patch.object(m,'save',save),patch.object(m,'reader_class',factory)):
            p.start(); self.addCleanup(p.stop)
        out=io.StringIO()
        with contextlib.redirect_stdout(out): code=m.main(['--sha256',sha])
        self.assertEqual(code,0); self.assertEqual((len(self.h.commands),len(self.requests)),(4,1))
        self.assertEqual(set(records),{'attempt.claim','revision.json','result.json'})
        self.assertIsNone(readers[-1].token); self.assertIn('LOG_QUERY=0',out.getvalue())
        self.assertNotIn('Container failed to start',out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()): self.assertEqual(m.main(['--sha256',sha]),1)
        self.assertEqual((len(self.h.commands),len(self.requests)),(4,1))

if __name__=='__main__': unittest.main()
