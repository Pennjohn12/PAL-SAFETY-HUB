import ast
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
import urllib.error
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module
m = load('cause', 'tools/package8-consolidated-diagnosis.py')
p = load('fixture', 'tests/package8-disabled-postcheck.test.py')

def evidence(message='Build failed with status: FAILURE'):
    files = {key: (b'{}', None) for key in ('STARTED','readiness.log','preflight.json','deploy-start.json','deploy.log','deploy-exit.json','RESULT','firebase-debug.log')}
    files['deploy-exit.json'] = (b'{"exit":2}', None)
    files['deploy.log'] = (b'unknown private information', None)
    for name in p.m.NAMES:
        function, _ = p.fixture(name)
        function['state'] = 'FAILED'
        function['stateMessages'] = [{'type':'untrusted', 'severity':'ERROR', 'message':message}]
        files[name+'-function.json'] = (json.dumps(function).encode(), None)
        files[name+'-run.json'] = (b'null', None)
        files[name+'-iam.json'] = (b'null', None)
    ns = {'BASE_FILES': {k:1 for k in files if not k.endswith(('-function.json','-run.json','-iam.json')) and k!='firebase-debug.log'},
          'NAMES':p.m.NAMES, 'evidence_files':lambda:files, 'evidence_summary':lambda f:None, 'load_postcheck':lambda:p.m}
    return ns, files

class Tests(unittest.TestCase):
    def test_build_transport_is_fixed_and_scoped(self):
        identifier='projects/pal-safety-hub-staging/locations/us-central1/builds/synthetic'
        class Opener:
            def __init__(self,error): self.error=error
            def open(self,*a,**k): raise self.error
        for error, expected in [(urllib.error.HTTPError('x',403,'secret',{},None),'FORBIDDEN'),
                                (urllib.error.HTTPError('x',404,'secret',{},None),'NOT_FOUND'),
                                (TimeoutError('secret'),'TIMEOUT')]:
            self.assertEqual(m.build_get(Opener(error),identifier,'token')[0],expected)
        with self.assertRaises(ValueError): m.build_get(Opener(AssertionError()),'projects/production/builds/x','token')

    def test_live_context_gate_and_incomplete_builds(self):
        ns={'NAMES':p.m.NAMES,'load_postcheck':lambda:p.m,'NoRedirect':m.urllib.request.HTTPRedirectHandler,
            'bound_service':lambda f:None,'get_json':lambda *a:('NOT_FOUND',None),
            'reconcile':lambda name,*a:(f'P8_READBACK_RESOURCE|NAME={name}|CLASS=ABSENT','ABSENT')}
        out=io.StringIO()
        with patch.object(m,'context',side_effect=ValueError('private')),patch.object(m.urllib.request,'build_opener') as opener,contextlib.redirect_stdout(out):
            with self.assertRaises(ValueError): m.live(ns,{})
            opener.assert_not_called()
        with patch.object(m,'context',return_value='private-token') as context,patch.object(m,'build_get') as getter,contextlib.redirect_stdout(out):
            with self.assertRaises(ValueError): m.live(ns,{})
            getter.assert_not_called()
            context.assert_not_called()
        self.assertNotIn('private-token',out.getvalue())

    def test_family_aggregation_and_log_fallback(self):
        groups=[{'BUILD_PERMISSION'},{'BUILD_FAILURE'},{'DEPENDENCY_ENGINE'},{'DEPENDENCY_LOCK'}]*2
        self.assertEqual(m.aggregate(groups[:7],{'UNCLASSIFIED'}),('BUILD_STAGE_SYSTEMIC','FUNCTION_MESSAGES'))
        for category in ('API_DISABLED','QUOTA','TIMEOUT'):
            self.assertEqual(m.aggregate([{category}]*7,set()),('PLATFORM_STAGE_SYSTEMIC','FUNCTION_MESSAGES'))
        self.assertEqual(m.aggregate([{'CLI_ORCHESTRATION'}]*7,set()),('CLI_STAGE_SYSTEMIC','FUNCTION_MESSAGES'))
        self.assertEqual(m.aggregate([{'BUILD_FAILURE','RUN_CREATE'}]*7,set())[0],'MIXED')
        self.assertEqual(m.aggregate([{'UNCLASSIFIED'}]*7,{'BUILD_FAILURE'}),('BUILD_STAGE_SYSTEMIC','LOG_ONLY'))
        for categories in ({'UNCLASSIFIED'},{'BUILD_FAILURE','RUN_CREATE'}):
            self.assertEqual(m.aggregate([{'UNCLASSIFIED'}]*7,categories)[0],'INSUFFICIENT_OFFLINE_EVIDENCE')

    def test_every_category_and_sensitive_suppression(self):
        phrases = {'BUILD_PERMISSION':'build service account missing permissions', 'DEPENDENCY_ENGINE':'EBADENGINE',
                   'DEPENDENCY_LOCK':'ERR_PNPM_OUTDATED_LOCKFILE', 'BUILD_FAILURE':'Build failed with status: FAILURE',
                   'RUN_CREATE':'failed to create Cloud Run service', 'RUN_HEALTH':'container failed to start',
                   'IAM_INVOKER':'failed to set IAM policy', 'API_DISABLED':'SERVICE_DISABLED',
                   'QUOTA':'RESOURCE_EXHAUSTED', 'TIMEOUT':'DEADLINE_EXCEEDED',
                   'CLI_ORCHESTRATION':'Error: An unexpected error has occurred.'}
        self.assertEqual(set(phrases), set(m.CATEGORIES))
        for category, phrase in phrases.items(): self.assertIn(category, m.categories(phrase))
        self.assertEqual(m.categories('private@example.com TOKEN=secret'), {'UNCLASSIFIED'})

    def test_step2_log_categories_exact_scope_and_sensitive_suppression(self):
        phrases = {
            'DEPENDENCY_ENGINE': 'EBADENGINE private@example.com TOKEN=secret',
            'DEPENDENCY_LOCK': 'ERR_PNPM_OUTDATED_LOCKFILE private path',
            'DEPENDENCY_RESOLUTION': 'ERESOLVE private package',
            'REGISTRY_NETWORK': 'EAI_AGAIN https://private.example/token',
            'PACKAGE_MANIFEST': 'ENOENT private/package.json',
            'RESOURCE_LIMIT': 'heap out of memory private',
            'FILESYSTEM_PERMISSION': 'EACCES private',
            'USER_SCRIPT': 'ELIFECYCLE private script',
        }
        self.assertEqual(set(phrases), set(m.STEP_LOG_PATTERNS) | {'USER_SCRIPT'})
        for category, phrase in phrases.items():
            self.assertEqual(m.classify_step2_log(f'Step #2: {phrase}\n'.encode()), category)
        self.assertEqual(m.classify_step2_log(b'Step #1: EBADENGINE\nStep #2: private\n'), 'UNKNOWN')
        self.assertEqual(m.classify_step2_log(b'Step #1: EBADENGINE\n'), 'MALFORMED')
        self.assertEqual(m.classify_step2_log(b'Step #2: EBADENGINE ERESOLVE\n'), 'MIXED')
        self.assertEqual(m.classify_step2_log(b'ERROR: build step 2 failed with non-zero status\n'), 'UNKNOWN')
        for bad in (b'', b'\xff', b'Step #2: private\r\n', b'Step #2: private\x00'):
            self.assertEqual(m.classify_step2_log(bad), 'MALFORMED')
        output = m.classify_step2_log(b'Step #2: EBADENGINE private@example.com TOKEN=secret\n')
        self.assertEqual(output, 'DEPENDENCY_ENGINE')
        self.assertNotIn('private', output); self.assertNotIn('secret', output)

    def test_step2_metadata_exact_malformed_and_drift(self):
        saved={'source':{'bucket':'fixed','object':'fixed','generation':'1'}}
        exact={'status':'FAILURE','failureInfo':{'type':'USER_BUILD_STEP'},
               'serviceAccount':f'projects/{m.PROJECT}/serviceAccounts/{p.m.BUILD_WORKER}',
               'source':{'storageSource':dict(saved['source'])},
               'steps':[{'status':'SUCCESS'},{'status':'SUCCESS'},{'status':'FAILURE'}]}
        self.assertEqual(m.step2_metadata(exact,saved,p.m),'EXACT')
        for key, value in [('status','SUCCESS'),('failureInfo',{'type':'LOGGING_FAILURE'}),
                           ('serviceAccount','projects/other/serviceAccounts/private')]:
            changed=dict(exact); changed[key]=value
            self.assertEqual(m.step2_metadata(changed,saved,p.m),'DRIFT')
        changed=json.loads(json.dumps(exact)); changed['source']['storageSource']['generation']='2'
        self.assertEqual(m.step2_metadata(changed,saved,p.m),'DRIFT')
        for steps, expected in [(None,'MALFORMED'),([{}, {}, {'status':'PRIVATE'}],'MALFORMED'),
                                ([{'status':'SUCCESS'},{'status':'FAILURE'},{'status':'SUCCESS'}],'DRIFT'),
                                ([{'status':'SUCCESS'},{'status':'SUCCESS'},{'status':'FAILURE'},{'status':'FAILURE'}],'DRIFT')]:
            changed=dict(exact); changed['steps']=steps
            self.assertEqual(m.step2_metadata(changed,saved,p.m),expected)

    def test_step2_fields_classify_each_prerequisite_without_sensitive_output(self):
        saved={'name':f'projects/{m.PROJECT}/locations/us-central1/builds/fixed',
               'source':{'bucket':'fixed','object':'fixed','generation':'1'}}
        exact={'name':saved['name'],'status':'FAILURE','failureInfo':{'type':'USER_BUILD_STEP'},
               'serviceAccount':f'projects/{m.PROJECT}/serviceAccounts/{p.m.BUILD_WORKER}',
               'source':{'storageSource':dict(saved['source'])},
               'steps':[{'status':'SUCCESS'},{'status':'SUCCESS'},{'status':'FAILURE'}]}
        expected={'SCHEMA':'VALID','STATUS':'FAILURE','FAILURE_TYPE':'USER_BUILD_STEP',
                  'WORKER':'EXPECTED','SOURCE':'MATCH_SAVED','STEPS':'ONLY_STEP_2_FAILURE'}
        self.assertEqual(m.step2_fields(exact,saved,p.m),expected)
        cases=(
            ('SCHEMA','INVALID',lambda value:value.update(name='private-sensitive')),
            ('STATUS','OTHER',lambda value:value.update(status='SUCCESS')),
            ('FAILURE_TYPE','OTHER',lambda value:value.update(failureInfo={'type':'LOGGING_FAILURE'})),
            ('WORKER','OTHER',lambda value:value.update(serviceAccount='private-sensitive')),
            ('SOURCE','MISMATCH',lambda value:value['source']['storageSource'].update(generation='2')),
            ('STEPS','OTHER',lambda value:value.update(steps=[{'status':'SUCCESS'},{'status':'FAILURE'},{'status':'SUCCESS'}])),
        )
        for field, classification, mutate in cases:
            value=json.loads(json.dumps(exact)); mutate(value)
            result=m.step2_fields(value,saved,p.m)
            self.assertEqual(result[field],classification)
            self.assertEqual(set(result),set(expected))
            self.assertNotIn('private-sensitive',repr(result))
        self.assertEqual(set(m.step2_fields(None,saved,p.m).values()),{'UNAVAILABLE'})

    def test_offline_systemic_and_insufficient_and_mixed(self):
        for phrase, expected in [('Build failed with status: FAILURE','BUILD_STAGE_SYSTEMIC'),
                                 ('failed to create Cloud Run service','RUN_CREATE_SYSTEMIC'),
                                 ('failed to set IAM policy','INVOKER_STAGE_SYSTEMIC'), ('private','INSUFFICIENT_OFFLINE_EVIDENCE')]:
            ns, _ = evidence(phrase)
            lines, builds, disposition = m.offline(ns)
            self.assertEqual(disposition, expected); self.assertEqual(len(lines), 8)
            self.assertNotIn('private', '\n'.join(lines))
        ns, files = evidence()
        name = p.m.NAMES[0]; value=json.loads(files[name+'-function.json'][0]); value['stateMessages']=[]
        files[name+'-function.json']=(json.dumps(value).encode(), None)
        self.assertEqual(m.offline(ns)[2], 'MIXED')

    def test_incomplete_corrupt_and_invalid_saved_pattern(self):
        for change in ('missing', 'corrupt', 'present-run', 'exit'):
            ns, files = evidence()
            key = p.m.NAMES[-1]+'-function.json'
            if change == 'missing': del files[key]
            elif change == 'corrupt': files[key]=(b'no-json',None)
            elif change == 'exit': files['deploy-exit.json']=(b'{"exit":0}',None)
            else: files[p.m.NAMES[-1]+'-run.json']=(b'{}',None)
            with self.assertRaises(Exception): m.offline(ns)

    def test_all_states_unknown_and_message_shape(self):
        name=p.m.NAMES[0]
        for state in sorted(m.STATES) + ['PRIVATE_STATE']:
            function,_=p.fixture(name); function['state']=state
            line,_,_=m.profile(name,function,p.m)
            self.assertIn('|STATE='+('UNKNOWN' if state=='PRIVATE_STATE' else state)+'|',line)
        for bad in (None, 'private', [None], [{}]*33):
            function,_=p.fixture(name); function['stateMessages']=bad
            with self.assertRaises(ValueError): m.profile(name,function,p.m)

    def test_context_failure_order_no_token_before_valid_project(self):
        cases=[([(1,b'')], 'ACCOUNT_COMMAND_FAILED',1),
               ([(0,b'private\n')], 'ACCOUNT_MISMATCH',1),
               ([(0,(m.ACCOUNT+'\n').encode()),(1,b'')], 'PROJECT_COMMAND_FAILED',2),
               ([(0,(m.ACCOUNT+'\n').encode()),(0,b'wrong\n')], 'PROJECT_MISMATCH',2)]
        for results, marker, count in cases:
            out=io.StringIO()
            with patch.object(m,'context_command',side_effect=results) as command, contextlib.redirect_stdout(out):
                with self.assertRaises(ValueError): m.context()
            self.assertEqual(command.call_count,count); self.assertIn(marker,out.getvalue())
            self.assertNotIn('private',out.getvalue())

    def test_context_unset_override_is_process_only_and_verified(self):
        account=(0,(m.ACCOUNT+'\n').encode()); exact=(0,(m.PROJECT+'\n').encode()); token=(0,b'abcdefghijklmnopqrstuvwx\n')
        for unset in (b'(unset)\n',b'\n',b''):
            with patch.object(m,'context_command',side_effect=[account,(0,unset),exact,token]) as command,contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(m.context(),'abcdefghijklmnopqrstuvwx')
            self.assertEqual([c.kwargs.get('project_override',False) for c in command.call_args_list],[False,False,True,True])
            self.assertIn('PROJECT_UNSET_OVERRIDE_VERIFIED',out.getvalue())
        for initial in (b'(unset)\n',b''):
            for verify in ((1,b''),(0,b'other\n')):
                with patch.object(m,'context_command',side_effect=[account,(0,initial),verify]) as command,contextlib.redirect_stdout(io.StringIO()) as out:
                    with self.assertRaises(ValueError): m.context()
                self.assertEqual(command.call_count,3); self.assertIn('PROJECT_MISMATCH',out.getvalue())
        with patch.object(m,'context_command',side_effect=[account,(0,b'other\n')]) as command,contextlib.redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(ValueError): m.context()
        self.assertEqual(command.call_count,2); self.assertNotIn('other',out.getvalue())

    def test_context_command_has_no_persistent_project_mutation(self):
        source=(ROOT/'tools/package8-consolidated-diagnosis.py').read_text()
        for phrase in ("'config', 'set'", "'config', 'unset'", "'config', 'configurations', 'activate'"):
            self.assertNotIn(phrase,source)
        captured=[]
        class Proc:
            stdout=io.BytesIO(b'');
            def __enter__(self): return self
            def __exit__(self,*a): pass
            def wait(self,timeout): return 0
            def terminate(self): pass
        with patch.object(m.subprocess,'Popen',side_effect=lambda *a,**k:(captured.append(k['env']) or Proc())):
            m.context_command(['config','get-value','project'],256)
            m.context_command(['config','get-value','project'],256,project_override=True)
        self.assertNotIn('CLOUDSDK_CORE_PROJECT',captured[0]); self.assertEqual(captured[1]['CLOUDSDK_CORE_PROJECT'],m.PROJECT)

    def test_token_failure_and_valid_never_output_token(self):
        baseline=[(0,(m.ACCOUNT+'\n').encode()),(0,(m.PROJECT+'\n').encode())]
        for result, marker in [((1,b''),'COMMAND_FAILED'),((0,b'secret'),'MALFORMED'),((0,b'abcdefghijklmnopqrstuvwx\n'),'VALID')]:
            out=io.StringIO()
            with patch.object(m,'context_command',side_effect=baseline+[result]),contextlib.redirect_stdout(out):
                if marker=='VALID': self.assertEqual(m.context(),'abcdefghijklmnopqrstuvwx')
                else:
                    with self.assertRaises(ValueError):m.context()
            self.assertIn('TOKEN_'+marker,out.getvalue()); self.assertNotIn('abcdefghijkl',out.getvalue())

    def test_main_offline_never_calls_live_and_no_partial_output(self):
        ns, files=evidence(); out=io.StringIO()
        files[p.m.NAMES[-1]+'-function.json']=(b'corrupt',None)
        with patch.object(m.sys,'argv',['cause','--offline-only']),patch.object(m,'load_definitions',return_value=ns),patch.object(m,'live') as live,contextlib.redirect_stdout(out):
            self.assertEqual(m.main(),1);live.assert_not_called()
        self.assertEqual(out.getvalue(),'P8_CAUSE_STOP|OFFLINE\n')

    def test_cli_invalid_argument_is_fixed_exit_one_and_empty_stderr(self):
        result=subprocess.run([sys.executable,str(ROOT/'tools/package8-consolidated-diagnosis.py'),'--private-secret'],
                              stdin=subprocess.DEVNULL,capture_output=True,check=False)
        self.assertEqual(result.returncode,1)
        self.assertEqual(result.stdout.splitlines(),[b'P8_CAUSE_STOP|ARGUMENT'])
        self.assertEqual(result.stderr,b'')

    def test_step2_exception_is_fixed_and_sensitive_suppressed(self):
        ns,_=evidence(); out=io.StringIO()
        with patch.object(m.sys,'argv',['cause','--approved-current-seven-build-step-logs']),patch.object(m,'load_definitions',return_value=ns),patch.object(m,'step_live',side_effect=RuntimeError('private@example.com TOKEN=secret')),contextlib.redirect_stdout(out):
            self.assertEqual(m.main(),1)
        self.assertTrue(out.getvalue().endswith('P8_CAUSE_STOP|STEP2\n'))
        self.assertNotIn('private',out.getvalue()); self.assertNotIn('secret',out.getvalue())

    def test_live_only_explicit(self):
        for mode, phrase, called, step_called in [('--offline-only','private',False,False),('--approved-current-seven-builds','private',True,False),('--approved-current-seven-builds','Build failed with status: FAILURE',True,False),('--approved-current-seven-build-step-logs','private',False,True)]:
            ns,_=evidence(phrase)
            with patch.object(m.sys,'argv',['cause',mode]),patch.object(m,'load_definitions',return_value=ns),patch.object(m,'live') as live,patch.object(m,'step_live') as step_live,contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.main(),0); self.assertEqual(live.called,called); self.assertEqual(step_live.called,step_called)

    def test_step_live_buffers_fixed_rows_and_aggregates(self):
        ns,_=evidence(); _,builds,_=m.offline(ns)
        for i,name in enumerate(p.m.NAMES): builds[name]['name']=f'projects/{m.PROJECT}/locations/us-central1/builds/synthetic-{i}'
        ns.update({'NoRedirect':m.urllib.request.HTTPRedirectHandler,'load_postcheck':lambda:p.m,
                   'get_json':lambda opener,url,token:('OK',{'buildConfig':{'build':next(value['name'] for name,value in builds.items() if url.endswith('/'+name))}})})
        def current(opener,identifier,token):
            saved=next(value for value in builds.values() if value['name']==identifier)
            return 'OK', {'name':identifier,'status':'FAILURE','failureInfo':{'type':'USER_BUILD_STEP'},
                          'serviceAccount':f'projects/{m.PROJECT}/serviceAccounts/{p.m.BUILD_WORKER}',
                          'source':{'storageSource':dict(saved['source'])},
                          'steps':[{'status':'SUCCESS'},{'status':'SUCCESS'},{'status':'FAILURE'}]}
        out=io.StringIO()
        with patch.object(m,'context',return_value='private-token'),patch.object(m,'build_get',side_effect=current) as get,patch.object(m,'build_log',return_value=('OK',b'Step #2: EBADENGINE private@example.com TOKEN=secret\n')) as logs,contextlib.redirect_stdout(out):
            m.step_live(ns,builds)
        text=out.getvalue()
        self.assertEqual(get.call_count,7); self.assertEqual(logs.call_count,7)
        self.assertEqual(text.count('P8_STEP2_BUILD|'),7)
        self.assertEqual(text.count('|SCHEMA=VALID|STATUS=FAILURE|FAILURE_TYPE=USER_BUILD_STEP'
                                    '|WORKER=EXPECTED|SOURCE=MATCH_SAVED|STEPS=ONLY_STEP_2_FAILURE|'),7)
        self.assertIn('DISPOSITION=SYSTEMIC_DEPENDENCY_ENGINE',text)
        self.assertTrue(text.endswith('P8_STEP2_DIAGNOSTIC_COMPLETE\n'))
        for secret in ('private-token','private@example.com','TOKEN=secret','synthetic-'):
            self.assertNotIn(secret,text)
        with patch.object(m,'context',return_value='token'),patch.object(m,'build_get',return_value=('FORBIDDEN',None)),patch.object(m,'build_log') as logs,contextlib.redirect_stdout(io.StringIO()) as out:
            m.step_live(ns,builds)
        logs.assert_not_called(); self.assertIn('DISPOSITION=INCOMPLETE',out.getvalue())
        ns['get_json']=lambda *args:('OK',{'buildConfig':{'build':'projects/pal-safety-hub-staging/locations/us-central1/builds/other'}})
        with patch.object(m,'context',return_value='token'),patch.object(m,'build_get') as get,patch.object(m,'build_log') as logs,contextlib.redirect_stdout(io.StringIO()) as out:
            m.step_live(ns,builds)
        get.assert_not_called(); logs.assert_not_called(); self.assertIn('BINDING=DRIFT',out.getvalue())

    def test_build_log_command_is_exact_bounded_and_non_mutating(self):
        identifier=f'projects/{m.PROJECT}/locations/us-central1/builds/synthetic'
        captured=[]
        class Proc:
            pid=12345
            stdout=io.BytesIO(b'Step #2: private\n')
            def wait(self,timeout): return 0
            def terminate(self): pass
            def poll(self): return 0
        with patch.object(m.subprocess,'Popen',side_effect=lambda args,**kwargs:(captured.append((args,kwargs)) or Proc())),patch.object(m.os,'killpg',side_effect=ProcessLookupError,create=True):
            self.assertEqual(m.build_log(identifier),('OK',b'Step #2: private\n'))
        args,kwargs=captured[0]
        self.assertEqual(args[-5:],['builds','log','synthetic','--region=us-central1','--project='+m.PROJECT])
        self.assertEqual(kwargs['stderr'],m.subprocess.DEVNULL); self.assertEqual(kwargs['env']['CLOUDSDK_CORE_PROJECT'],m.PROJECT)
        self.assertTrue(kwargs['start_new_session'])
        with self.assertRaises(ValueError): m.build_log('projects/production/locations/us-central1/builds/x')

    def test_build_log_cap_stops_exact_process_group_and_discards_bytes(self):
        identifier=f'projects/{m.PROJECT}/locations/us-central1/builds/synthetic'
        class Proc:
            pid=24680
            stdout=io.BytesIO(b'X'*(m.STEP_LOG_LIMIT+1))
            def wait(self,timeout): return 0
        calls=[]
        def killpg(pid,signal):
            calls.append((pid,signal))
            if signal == 0 and len(calls) > 2: raise ProcessLookupError
        with patch.object(m.subprocess,'Popen',return_value=Proc()),patch.object(m.os,'killpg',side_effect=killpg,create=True),patch.object(m.time,'sleep'):
            self.assertEqual(m.build_log(identifier),('CAPPED',b''))
        self.assertIn((24680,m.signal.SIGTERM),calls)
        self.assertEqual(calls[-1],(24680,0))

    def test_build_log_teardown_uncertainty_is_fixed_and_non_success(self):
        identifier=f'projects/{m.PROJECT}/locations/us-central1/builds/synthetic'
        class Proc:
            pid=13579
            stdout=io.BytesIO(b'X'*(m.STEP_LOG_LIMIT+1))
            def wait(self,timeout): return 0
        with patch.object(m.subprocess,'Popen',return_value=Proc()),patch.object(m.os,'killpg',return_value=None,create=True),patch.object(m.time,'monotonic',side_effect=range(20)),patch.object(m.time,'sleep'):
            self.assertEqual(m.build_log(identifier),('TEARDOWN_FAILED',b''))

    def test_current_28_scoped_reads_buffered_and_failure_continues(self):
        ns,_=evidence(); _,builds,_=m.offline(ns)
        for i,name in enumerate(p.m.NAMES): builds[name]['name']=f'projects/{m.PROJECT}/locations/us-central1/builds/synthetic-{i}'
        diagnostic=load('readback','tools/package8-disabled-readback-diagnostic.py')
        urls=[]; out=io.StringIO()
        def get(opener,url,token):
            self.assertNotIn('P8_CURRENT_RESOURCE',out.getvalue())
            urls.append(url)
            index=len(urls)
            if index==1: return 'FORBIDDEN',None
            if index==6: return 'OK',{}
            if index==9: return 'TIMEOUT',None
            return 'NOT_FOUND',None
        def buildget(opener,identifier,token):
            self.assertNotIn('P8_CURRENT_RESOURCE',out.getvalue())
            urls.append('https://cloudbuild.googleapis.com/v1/'+identifier)
            return 'NOT_FOUND',None
        ns.update({'get_json':get,'reconcile':diagnostic.reconcile,'NoRedirect':diagnostic.NoRedirect})
        with patch.object(m,'context',return_value='SECRET'),patch.object(m,'build_get',side_effect=buildget),contextlib.redirect_stdout(out):
            m.live(ns,builds)
        expected=[]
        for name in p.m.NAMES:
            expected += [f'https://cloudfunctions.googleapis.com/v2/projects/{m.PROJECT}/locations/us-central1/functions/{name}',
                         f'https://run.googleapis.com/v2/projects/{m.PROJECT}/locations/us-central1/services/{name.lower()}',
                         f'https://run.googleapis.com/v2/projects/{m.PROJECT}/locations/us-central1/services/{name.lower()}:getIamPolicy']
        expected += ['https://cloudbuild.googleapis.com/v1/'+builds[n]['name'] for n in p.m.NAMES]
        self.assertEqual(urls,expected); self.assertEqual(len(urls),28)
        self.assertEqual(out.getvalue().count('P8_CURRENT_RESOURCE|'),7)
        self.assertEqual(out.getvalue().count('P8_CURRENT_BUILD|'),7)
        self.assertIn('CURRENT_UNVERIFIABLE',out.getvalue()); self.assertNotIn('SECRET',out.getvalue())
        self.assertIn('|NAME='+p.m.NAMES[1]+'|CLASS=DRIFT|',out.getvalue())
        self.assertIn('|NAME='+p.m.NAMES[2]+'|CLASS=UNVERIFIABLE|',out.getvalue())
        self.assertIn('|NAME='+p.m.NAMES[3]+'|CLASS=ABSENT|',out.getvalue())
        self.assertNotIn('|DISABLED=',out.getvalue())
        self.assertEqual(out.getvalue().count('|DISABLED_METADATA='),7)
        builds[p.m.NAMES[1]]['name']=builds[p.m.NAMES[0]]['name']
        with self.assertRaises(ValueError): m.validate_builds(ns,builds)

    def test_build_profile_fields_and_private_suppression(self):
        saved={'source':{'bucket':'private','object':'private','generation':'1'}}
        value={'status':'FAILURE','serviceAccount':f'projects/{m.PROJECT}/serviceAccounts/{p.m.BUILD_WORKER}',
               'source':{'storageSource':saved['source']},'failureInfo':{'type':'USER_BUILD_STEP','detail':'secret EBADENGINE'},
               'createTime':'2026-09-12T00:00:00Z','startTime':'2026-09-12T00:01:00Z','finishTime':'2026-09-12T00:02:00Z',
               'steps':[{'name':'private','args':['secret'],'status':'SUCCESS'},{'status':'FAILURE'}]}
        line,status,cats=m.build_profile(p.m.NAMES[0],'OK',value,saved,p.m)
        self.assertIn('WORKER_EXACT=1|SOURCE_MATCH=1|TIMELINE=VALID_ORDERED',line)
        self.assertIn('FAILED_STEPS=1:FAILURE',line); self.assertEqual(cats,{'DEPENDENCY_ENGINE'})
        self.assertNotIn('secret',line); self.assertNotIn('private',line)
        for bad_status in (None, [], 'PRIVATE_UNKNOWN'):
            value['steps']=[{'status':bad_status}]
            row,_,_=m.build_profile(p.m.NAMES[0],'OK',value,saved,p.m)
            self.assertIn('STEP_SCHEMA=INVALID_OR_MISSING',row)
            self.assertIn('UNKNOWN_STEP_STATUS_COUNT=1|FAILED_STEP_COUNT=UNVERIFIABLE',row)
        for bad in (None,[],{'status':[],'steps':[None],'failureInfo':[]}):
            line,_,_=m.build_profile(p.m.NAMES[0],'MALFORMED',bad,saved,p.m)
            self.assertIn('TIMELINE=INVALID_OR_MISSING',line)

    def test_build_response_exact_binding_and_malformed(self):
        identifier=f'projects/{m.PROJECT}/locations/us-central1/builds/synthetic'
        class Response:
            status=200; headers={}
            def __init__(self,value): self.value=value
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def geturl(self): return 'https://cloudbuild.googleapis.com/v1/'+identifier
            def read(self,cap): return json.dumps(self.value).encode()
        class Opener:
            def __init__(self,value): self.value=value
            def open(self,request,timeout):
                self.request=request; return Response(self.value)
        for value,expected in [(None,'MALFORMED'),({'name':'other','status':'FAILURE'},'MALFORMED'),
                               ({'name':identifier,'status':[]},'MALFORMED'),({'name':identifier,'status':'FAILURE'},'OK')]:
            opener=Opener(value)
            self.assertEqual(m.build_get(opener,identifier,'SECRET')[0],expected)
            self.assertEqual(opener.request.get_method(),'GET')

    def test_build_scope_and_no_mutating_calls(self):
        for value in (None, [], 'projects/production/locations/us-central1/builds/x','https://evil','projects/pal-safety-hub-staging/locations/us-east1/builds/x'):
            self.assertIsNone(m.build_name(value))
        source=(ROOT/'tools/package8-consolidated-diagnosis.py').read_text()
        tree=ast.parse(source)
        forbidden={'write','write_text','write_bytes','unlink','mkdir','chmod','rename','remove'}
        self.assertFalse(forbidden & {getattr(n.func,'attr','') for n in ast.walk(tree) if isinstance(n,ast.Call)})
        self.assertNotIn("method='POST'",source)
        for phrase in ('add-iam-policy-binding','remove-iam-policy-binding',' deploy ',' delete ',' update ',' create '):
            self.assertNotIn(phrase,source)
        for name in ('offline','profile','categories'):
            fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name)
            calls={getattr(n.func,'id','') for n in ast.walk(fn) if isinstance(n,ast.Call)}
            self.assertFalse(calls & {'context','live','context_command'})

if __name__=='__main__': unittest.main()
