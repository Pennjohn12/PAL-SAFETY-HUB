import ast
import copy
import importlib.util
import io
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    value=importlib.util.module_from_spec(spec); spec.loader.exec_module(value); return value
m=load('next_diag','tools/package8-next-postcheck-diagnostic.py')

class DiagnosticTests(unittest.TestCase):
    def record(self):
        prefix='projects/pal-safety-hub-staging/locations/us-central1/'
        return {'name':prefix+'operations/test-1','done':True,'failed':False,'build':prefix+'builds/build-1'}

    def test_projection_carrier_is_explicit_bounded_and_fail_closed(self):
        original=self.record(); result=m.carrier(original)
        self.assertEqual(result['metadata']['target'],m.TARGET)
        self.assertEqual(original,self.record())
        for change in ({'done':1},{'failed':0},{'extra':'sensitive'},
                       {'name':'projects/foreign/operations/x'},{'build':'latest'}):
            with self.assertRaises(ValueError): m.carrier({**original,**change})

    def test_fixed_reason_and_stage_suppress_sensitive_text(self):
        for message in ('uid@example.invalid token /private/path','NEXT_IMAGE_SCOPE extra','NEXT_IMAGE_SCOPE\n'):
            self.assertEqual(m.classify(ValueError(message),{'NEXT_IMAGE_SCOPE'}),('UNCLASSIFIED_CHECK_FAILURE','POSTCHECK'))
        error=ValueError('NEXT_IMAGE_SCOPE'); error.provider_stage='RUNTIME'
        self.assertEqual(m.classify(error,{'NEXT_IMAGE_SCOPE'}),('NEXT_IMAGE_SCOPE','RUNTIME'))
        self.assertEqual(m.reasons({'tools/x.py':b"raise ValueError('NEXT_IMAGE_SCOPE')"}),{'NEXT_IMAGE_SCOPE'})

    def test_session_is_exact_four_commands_and_wrong_account_stops(self):
        replies=[(m.ACCOUNT+'\n').encode(),m.canonical({'core':{'account':m.ACCOUNT,'project':m.PROJECT}}),
            m.canonical({'projectId':m.PROJECT,'projectNumber':'353920863212','lifecycleState':'ACTIVE'}),b'a'*30+b'\n']
        calls=[]
        def command(args,cap): calls.append(args); return replies[len(calls)-1]
        checker=types.SimpleNamespace(require_standard_context=lambda _:None)
        adapter=m.ReadOnly(types.SimpleNamespace(command=command),types.SimpleNamespace(parse=m.parse),checker)
        adapter.session(); self.assertEqual((adapter.cli,adapter.http),(4,0))
        self.assertEqual([x[1:3] for x in calls],[['auth','list'],['config','list'],['projects','describe'],['auth','print-access-token']])
        self.assertEqual(adapter.token,'a'*30)
        bad=m.ReadOnly(types.SimpleNamespace(command=lambda *args:b'other\n'),types.SimpleNamespace(parse=m.parse),checker)
        with self.assertRaises(ValueError): bad.session()
        self.assertEqual(bad.cli,1); self.assertIsNone(bad.token)

    def test_routes_cannot_escape_exact_target_or_operation_resources(self):
        routes=[('FUNCTION',('cloudfunctions.googleapis.com','/v2/'+m.TARGET)),
            ('RUN',('run.googleapis.com','/v2/'+m.SERVICE)),
            ('POLICY',('run.googleapis.com','/v2/'+m.SERVICE+':getIamPolicy?options.requestedPolicyVersion=3')),
            ('BUILD',('cloudbuild.googleapis.com','/v1/'+self.record()['build'])),
            ('REVISION',('run.googleapis.com','/v2/'+m.SERVICE+'/revisions/approveemployeelinkv1-00001-abc')),
            ('MANAGED',('storage.googleapis.com','/storage/v1/b/gcf-v2-sources-353920863212-us-central1/o/approveEmployeeLinkV1%2Ffunction-source.zip?generation=123&fields=bucket,name,generation,size,md5Hash,contentType,timeCreated'))]
        for label,route in routes:
            self.assertTrue(m.route_allowed(label,route))
            self.assertFalse(m.route_allowed(label,(route[0],route[1]+'/extra')))
            self.assertFalse(m.route_allowed(label,('attacker.invalid',route[1])))
            self.assertFalse(m.route_allowed(label,(route[0],route[1].replace('pal-safety-hub-staging','foreign').replace('353920863212','999'))))
        self.routes=routes

    def test_http_is_get_only_six_max_no_error_body_or_redirect(self):
        self.test_routes_cannot_escape_exact_target_or_operation_resources()
        calls=[]; reads=[]
        class Response:
            status=200
            def getheader(self,*args): return 'identity'
            def read(self,n): reads.append(n); return b'{}'
        response=Response()
        class Connection:
            def __init__(self,*args,**kwargs): pass
            def request(self,*args,**kwargs): calls.append((args,kwargs))
            def getresponse(self): return response
            def close(self): pass
        adapter=m.ReadOnly(None,types.SimpleNamespace(parse=m.parse),None); adapter.cli=4; adapter.token='memory-only'
        with patch.object(m.http.client,'HTTPSConnection',Connection):
            for label,route in self.routes: adapter.get(label,route)
            with self.assertRaises(ValueError): adapter.get(*self.routes[0])
        self.assertEqual(adapter.http,6); self.assertEqual(len(calls),6)
        self.assertTrue(all(args[0]=='GET' for args,_ in calls))
        response.status=302; reads.clear()
        adapter.http=0
        with patch.object(m.http.client,'HTTPSConnection',Connection),self.assertRaises(ValueError): adapter.get(*self.routes[0])
        self.assertEqual(reads,[])

    def test_real_pinned_verifier_reports_only_fixed_failure_not_acceptance(self):
        cases=load('next_diag_existing_cases','tests/package8-next-disabled-postcheck.test.py')
        case=cases.PostcheckTests('test_actual_postcheck_accepts_only_limited_provider_link_credit')
        case.setUp(); self.addCleanup(case.doCleanups)
        args=copy.deepcopy(case.args)
        parsed=case.integration.operation(args['completed_operation'])
        args['completed_operation']=m.carrier(parsed)
        result=cases.m.verify(**args); self.assertFalse(result['releaseReady'])
        args['revision']['containers'][0]['image']='foreign@sha256:'+'a'*64
        with self.assertRaises(ValueError) as captured: cases.m.verify(**args)
        self.assertEqual(m.classify(captured.exception,{'NEXT_IMAGE_SCOPE'}),('NEXT_IMAGE_SCOPE','POSTCHECK'))

    def test_main_has_no_mutating_calls_and_clears_token_in_finally(self):
        raw=(ROOT/'tools/package8-next-postcheck-diagnostic.py').read_text()
        tree=ast.parse(raw)
        requests=[node for node in ast.walk(tree) if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='request']
        self.assertEqual(len(requests),1); self.assertEqual(ast.literal_eval(requests[0].args[0]),'GET')
        self.assertIn('finally:\n        if io is not None: io.token=None',raw)
        self.assertNotIn('.patch(',raw); self.assertNotIn('unlink(',raw)

if __name__=='__main__': unittest.main()
