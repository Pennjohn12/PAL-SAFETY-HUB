"""Offline synthetic shape/actual-IO tests. No credentials, files or network."""
import ast
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]


def load(name,path):
    spec = importlib.util.spec_from_file_location(name,ROOT/path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


m = load('shape','tools/package8-scaling-shape-readback.py')
fixtures = load('integration','tests/package8-corrected-update-integration.test.py')


class ShapeTests(unittest.TestCase):
    def test_absent_empty_default_and_known_counts_are_fixed_categories(self):
        for scaling, expected in ((None,'ABSENT'),({},'EMPTY'),({'scalingMode':'AUTOMATIC'},'OBJECT')):
            value = {'name':m.SERVICE}
            if scaling is not None: value['scaling'] = scaling
            before = copy.deepcopy(value); result = m.summarize(value)
            self.assertEqual(result['serviceScaling']['shape'],expected)
            self.assertEqual(value,before)
        value = {'name':m.SERVICE,'scaling':{'scalingMode':'MANUAL','minInstanceCount':0,
                 'maxInstanceCount':1,'manualInstanceCount':24},
                 'template':{'scaling':{'maxInstanceCount':1},'maxInstanceRequestConcurrency':1}}
        result = m.summarize(value)
        self.assertEqual(result['serviceScaling'],{'shape':'OBJECT','unknownFieldsPresent':False,
            'minInstanceCount':'ZERO','maxInstanceCount':'ONE','manualInstanceCount':'OTHER_NONNEGATIVE',
            'scalingMode':'MANUAL'})
        self.assertEqual(result['revisionScaling']['minInstanceCount'],'ABSENT')
        self.assertEqual(result['revisionConcurrency'],'ONE')

    def test_types_unknown_fields_and_sensitive_values_never_escape(self):
        for v in (None,False,[],0,'SENSITIVE'):
            self.assertEqual(m.scaling_shape({'scaling':v},'scaling',True),{'shape':'INVALID_TYPE'})
        for v, label in ((False,'INVALID_TYPE'),('1','INVALID_TYPE'),(None,'INVALID_TYPE'),
                         (-1,'NEGATIVE'),(0,'ZERO'),(1,'ONE'),(999,'OTHER_NONNEGATIVE')):
            self.assertEqual(m.count_category(v),label)
        for v,label in (('SCALING_MODE_UNSPECIFIED','UNSPECIFIED'),('SENSITIVE','OTHER_STRING'),
                        (False,'INVALID_TYPE'),([], 'INVALID_TYPE')):
            result = m.summarize({'name':m.SERVICE,'scaling':{'scalingMode':v,'SENSITIVE_KEY':'SENSITIVE'}})
            self.assertEqual(result['serviceScaling']['scalingMode'],label)
            self.assertTrue(result['serviceScaling']['unknownFieldsPresent'])
            self.assertNotIn('SENSITIVE',json.dumps(result))
        result = m.summarize({'name':m.SERVICE,'template':{'scaling':{'manualInstanceCount':2}}})
        self.assertTrue(result['revisionScaling']['unknownFieldsPresent'])

    def test_exact_service_binding_and_duplicate_nonfinite_json(self):
        for name in (m.SERVICE,m.NUMBER_SERVICE): self.assertIn('serviceScaling',m.summarize({'name':name}))
        for value in (None,[],{}, {'name':m.SERVICE.upper()},{'name':m.SERVICE+'other'},
                      {'name':m.SERVICE.replace('pal-safety-hub-staging','foreign')}):
            with self.assertRaises(ValueError): m.summarize(value)
        for raw in (b'{"scaling":{},"scaling":{}}',b'{"x":{"minInstanceCount":0,"minInstanceCount":1}}',
                    b'{"x":NaN}',b'{"x":Infinity}',b'INVALID'):
            with self.assertRaises(ValueError): m.parse_metadata(raw)

    def test_local_load_pin_and_explicit_invocation_guard(self):
        with patch.object(m,'load') as loader, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(m.main([]),1); loader.assert_not_called()
        self.assertEqual(out.getvalue(),'P8_SCALING_SHAPE_STOP|LOCAL\n')
        with patch.object(m,'__file__',str(m.HERE/'package8-scaling-shape-readback.py')), \
             patch.object(m,'directory'), \
             patch.object(m.Path,'iterdir',return_value=iter([m.HERE/'package8-scaling-shape-readback.py'])), \
             patch.object(m,'read_private',return_value=b'WRONG_PIN'), \
             patch.object(m,'exec',create=True) as execute:
            with self.assertRaises(ValueError): m.load()
            execute.assert_not_called()
        execute = Mock(return_value=1)
        with patch.object(m,'load',return_value=('ARG',)),patch.object(m,'execute',execute):
            self.assertEqual(m.main(['--inspect-once']),1)
        execute.assert_called_once_with('ARG')

    def test_exact_api_guard_rejects_second_read_other_resources_and_mutations(self):
        tree = ast.parse((ROOT/'tools/package8-scaling-shape-readback.py').read_bytes())
        execute = next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='execute')
        guard = next(n for n in execute.body if isinstance(n,ast.FunctionDef) and n.name=='api')
        counter=types.SimpleNamespace(http=0)
        def original(*args): counter.http+=1; return 'FIXED'
        namespace = {'require':m.require,'HOST':m.HOST,'API_PATH':m.API_PATH,'io':counter,'original_api':original}
        exec(compile(ast.Module(body=[guard],type_ignores=[]),'exact_api_guard','exec'),namespace)
        for host,path,body,method in ((m.HOST,m.API_PATH,None,'PATCH'),('foreign',m.API_PATH,None,'GET'),
                                      (m.HOST,m.API_PATH+'other',None,'GET'),
                                      (m.HOST,m.API_PATH,b'BODY','GET')):
            with self.assertRaises(ValueError): namespace['api'](host,path,body,method)
        self.assertEqual(counter.http,0)
        self.assertEqual(namespace['api'](m.HOST,m.API_PATH),'FIXED')
        with self.assertRaises(ValueError): namespace['api'](m.HOST,m.API_PATH)
        self.assertEqual(counter.http,1)

    def test_existing_result_stops_before_reader_definitions(self):
        with patch.object(m,'__file__',str(m.HERE/'package8-scaling-shape-readback.py')), \
             patch.object(m,'directory'), \
             patch.object(m.Path,'iterdir',return_value=iter([m.HERE/'package8-scaling-shape-readback.py'])), \
             patch.object(m.os.path,'lexists',return_value=True),patch.object(m,'read_private') as read:
            with self.assertRaises(ValueError): m.load()
            read.assert_not_called()


class ActualIOTests(unittest.TestCase):
    def setUp(self): fixtures.IntegrationTests.setUp(self)

    def run_case(self, status=200, raw=None, claim_failure=False, evidence_failure=False,
                 session_failure=False, connection_failure=False):
        runner = load('runner','tools/package8-corrected-update-run.py'); base = runner.adapter()
        h = load('harness','tests/package8-sdk14-first-update-run.test.py')
        transport = h.FakeTransport(self.c,self.snap)
        saved=[]; requests=[]; instances=[]; opened=[]
        if raw is None:
            value=copy.deepcopy(self.c['run']); value['name']=m.SERVICE
            value.update(scaling={'minInstanceCount':0,'scalingMode':'AUTOMATIC'}, SENSITIVE='SENSITIVE')
            raw=json.dumps(value).encode()
        class Sink:
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def write(self,data): saved.append(data); return len(data)
            def flush(self): pass
            def fileno(self): return 1
        class Connection:
            def __init__(self,host,**kwargs):
                self.host=host; self.closed=False; instances.append(self)
                self.options=kwargs
            def request(self,method,path,body,headers):
                requests.append((self.host,path,method,body))
                if connection_failure: raise RuntimeError('SENSITIVE_TOKEN_PATH')
                self.headers=headers
            def getresponse(self): self.status=status; return self
            def read(self,cap):
                self.read_cap=cap; return raw[:cap]
            def close(self): self.closed=True
        def open_file(path,*args):
            opened.append(path)
            if (claim_failure and path.name.endswith('attempt.claim')) or \
                    (evidence_failure and path.name.endswith('result.json')):
                raise FileExistsError('SENSITIVE_PATH')
            return 1
        original_command=transport.command
        def command(args,cap):
            if session_failure: raise RuntimeError('SENSITIVE_CREDENTIAL')
            return original_command(args,cap)
        transport.command=command
        output=io.StringIO()
        previous_http=h.upload.http_once
        with patch.object(h,'r',base),patch.object(h,'flow',self.flow), \
             patch.object(m,'directory'),patch.object(m.os,'open',side_effect=open_file), \
             patch.object(m.os,'fdopen',return_value=Sink()),patch.object(m.os,'fsync'), \
             patch.object(m.os,'O_NOFOLLOW',0,create=True), \
             patch.object(m.http.client,'HTTPSConnection',Connection),contextlib.redirect_stdout(output):
            code=m.execute(base,self.flow,h.upload,transport,fixtures.PAYLOAD)
        text=output.getvalue()
        self.assertNotIn('SENSITIVE',text); self.assertNotIn('Bearer',text)
        self.assertNotIn('SENSITIVE',b''.join(saved).decode()); self.assertNotIn('Bearer',b''.join(saved).decode())
        self.assertIs(h.upload.http_once,previous_http)
        for obj in instances:
            self.assertTrue(obj.closed); self.assertEqual(obj.options['timeout'],30)
            self.assertEqual(obj.options['context'].verify_mode,2)
            self.assertTrue(obj.options['context'].check_hostname)
        self.assertLessEqual(len(requests),1)
        for request in requests: self.assertEqual(request,(m.HOST,m.API_PATH,'GET',None))
        self.assertTrue(all(p.parent==m.ROOT and p.name in
            (m.PREFIX+'attempt.claim',m.PREFIX+'result.json') for p in opened))
        return code,json.loads(text.split('P8_SCALING_SHAPE|')[1]),requests,transport.commands,saved

    def test_one_exact_get_and_four_session_commands_with_no_raw_persistence(self):
        code,result,requests,commands,saved=self.run_case()
        self.assertEqual(code,0,result); self.assertEqual(len(requests),1); self.assertEqual(len(commands),4)
        self.assertEqual([q[1:3] for q in commands],
                         [['auth','list'],['config','list'],['projects','describe'],['auth','print-access-token']])
        self.assertEqual(result['status'],m.STATUS); self.assertEqual(result['httpGets'],1)
        self.assertEqual(result['summary']['serviceScaling']['minInstanceCount'],'ZERO')
        for key in ('retryAllowed','releaseReady','package8Complete','independentImageAttestationVerified',
                    'deploymentChainVerified','buildPerformed'): self.assertIs(result[key],False)
        self.assertEqual(len(saved),2)

    def test_consumed_claim_and_session_failure_stop_before_http(self):
        for kwargs in ({'claim_failure':True},{'session_failure':True}):
            code,result,requests,commands,_=self.run_case(**kwargs)
            self.assertEqual(code,1); self.assertEqual(result['reason'],'SESSION_OR_CLAIM')
            self.assertEqual(requests,[]); self.assertEqual(commands,[])

    def test_http_errors_redirects_and_exceptions_never_retry(self):
        for kwargs in ({'status':403},{'status':302},{'connection_failure':True}):
            code,result,requests,commands,_=self.run_case(**kwargs)
            self.assertEqual(code,1); self.assertEqual(len(requests),1); self.assertEqual(len(commands),4)
            self.assertEqual(result['reason'],'SERVICE_READ_FAILED')

    def test_oversize_malformed_duplicate_and_foreign_service_are_fixed_denials(self):
        for raw in (b'X'*(m.CAP+1),b'{INVALID',b'{"name":"x","name":"y"}',
                    b'{"name":"foreign","SENSITIVE":"SENSITIVE"}'):
            code,result,requests,commands,_=self.run_case(raw=raw)
            self.assertEqual(code,1); self.assertEqual(len(requests),1)
            self.assertIn(result['reason'],('SERVICE_READ_FAILED','SUMMARY_INVALID'))

    def test_evidence_failure_overrides_success_without_another_read(self):
        code,result,requests,commands,_=self.run_case(evidence_failure=True)
        self.assertEqual(code,1); self.assertEqual(result['stage'],'EVIDENCE')
        self.assertEqual(len(requests),1); self.assertFalse(result['releaseReady'])


if __name__ == '__main__': unittest.main()
