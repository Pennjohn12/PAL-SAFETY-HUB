import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('readiness', Path(__file__).resolve().parents[1] / 'tools/package8-private-readiness.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class Response:
    status = 200
    headers = {'Content-Type':'application/json'}
    def __init__(self,data): self.data = data
    def geturl(self): return m.ACTAS_URL
    def read(self,limit): return self.data[:limit]
    def __enter__(self): return self
    def __exit__(self,*args): pass

class Opener:
    def __init__(self,data): self.data=data; self.calls=[]
    def open(self,request,timeout):
        self.calls.append((request,timeout))
        return Response(self.data)

class Tests(unittest.TestCase):
    def test_only_exact_actas_test_request(self):
        opener=Opener(b'{"permissions":["iam.serviceAccounts.actAs"]}')
        m.test_runtime_actas(opener,'synthetic-token')
        self.assertEqual(len(opener.calls),1)
        request,timeout=opener.calls[0]
        self.assertEqual(request.full_url,m.ACTAS_URL)
        self.assertEqual(request.method,'POST')
        self.assertEqual(json.loads(request.data),{'permissions':['iam.serviceAccounts.actAs']})
        self.assertEqual(timeout,20)

    def test_missing_extra_duplicate_permission_or_bad_body_fails(self):
        for data in (b'{}',b'{"permissions":[]}',b'{"permissions":["iam.serviceAccounts.actAs","other"]}',b'{"permissions":["iam.serviceAccounts.actAs","iam.serviceAccounts.actAs"]}', b'[]', b'x'*4097):
            with self.assertRaises((ValueError,TypeError)):
                m.test_runtime_actas(Opener(data),'synthetic-token')

    def test_redirect_rejected(self):
        with self.assertRaises(ValueError): m.NoRedirect().redirect_request(None)

    def test_no_permission_grants_or_deploy_commands(self):
        text=Path(m.__file__).read_text()
        for forbidden in ('set-iam-policy','add-iam-policy-binding','generateAccessToken','generateIdToken','--impersonate-service-account','firebase deploy','services enable'):
            self.assertNotIn(forbidden,text)

    def test_main_pass_and_permission_denial(self):
        def run(args,cap=2097152,command='gcloud'):
            if command != 'gcloud': return {'node':b'v22.23.2\n','firebase':b'15.28.1\n','pnpm':b'11.19.0\n'}[command]
            if args[:2]==['auth','list']: return (m.ACCOUNT+'\n').encode()
            if args[:2]==['auth','print-access-token']: return b'synthetic-token-123456789\n'
            if args[:2]==['projects','describe']: return json.dumps({'projectId':m.PROJECT,'projectNumber':m.NUMBER,'lifecycleState':'ACTIVE'}).encode()
            if args[0]=='builds': return json.dumps({'name':f'projects/{m.PROJECT}/locations/us-central1/defaultServiceAccount','serviceAccountEmail':m.WORKER}).encode()
            if args[0]=='functions': return json.dumps({'name':f'projects/{m.PROJECT}/locations/us-central1/functions/assignUserRoleV1','buildConfig':{'serviceAccount':m.WORKER}}).encode()
            if args[:2]==['projects','get-iam-policy']: return b'{"bindings":[]}'
            raise AssertionError(args)
        env={'CLOUDSDK_CORE_PROJECT':m.PROJECT,'FIREBASE_CLI_DISABLE_UPDATE_CHECK':'true','NO_UPDATE_NOTIFIER':'1'}
        for denied in (False,True):
            output=io.StringIO()
            with patch.dict(os.environ,env),patch.object(m.sys,'argv',['test']),patch.object(m,'run',side_effect=run),patch.object(m,'verify_private',return_value=None),patch.object(m,'verify_cli',return_value=None),patch.object(m,'tool_identity',return_value='P8_TOOL|synthetic'),patch.object(m.urllib.request,'build_opener',return_value=Opener(b'{}' if denied else b'{"permissions":["iam.serviceAccounts.actAs"]}')),contextlib.redirect_stdout(output):
                self.assertEqual(m.main(),int(denied))
            self.assertNotIn('synthetic-token',output.getvalue())
            self.assertIn('P8_PRIVATE_READINESS_STOP|RUNTIME_ACTAS' if denied else 'P8_PRIVATE_READINESS_PASS',output.getvalue())


class PrivateBoundary(unittest.TestCase):
    def test_official_cli_files_match_checked_in_manifest(self):
        root=Path(__file__).resolve().parents[1]
        manifest=json.loads((root/'PAL_CONTROL/PACKAGE_8_FIREBASE_15_28_1_MANIFEST.json').read_bytes())
        self.assertEqual(m.CLI_FILES,manifest['files'])
        self.assertEqual(len(m.CLI_FILES),11)
        for name,expected in m.CLI_FILES.items():
            body=(root/'output/package8-cli-15.28.1'/name).read_bytes()
            self.assertEqual((len(body),m.sha(body)),(expected['size'],expected['sha256']))

    def test_cli_integrity_failure_prevents_versions_and_cloud_calls(self):
        env={'CLOUDSDK_CORE_PROJECT':m.PROJECT,'FIREBASE_CLI_DISABLE_UPDATE_CHECK':'true','NO_UPDATE_NOTIFIER':'1'}
        output=io.StringIO()
        with patch.dict(os.environ,env),patch.object(m.sys,'argv',['test']),patch.object(m,'verify_private'),patch.object(m,'tool_identity'),patch.object(m,'verify_cli',side_effect=ValueError('changed')),patch.object(m,'run') as run,contextlib.redirect_stdout(output):
            self.assertEqual(m.main(),1)
            run.assert_not_called()
        self.assertIn('P8_PRIVATE_READINESS_STOP|CLI_INTEGRITY',output.getvalue())

    def test_commands_are_absolute_and_node_is_private(self):
        self.assertTrue(m.COMMANDS['node'][0].startswith(str(m.ROOT)))
        self.assertEqual(m.COMMANDS['firebase'],[m.NODE,m.FIREBASE])
        self.assertEqual(m.COMMANDS['pnpm'][0],m.NODE)
        self.assertEqual(m.COMMANDS['gcloud'],['/usr/lib/google-cloud-sdk/bin/gcloud'])
    def test_manifest_pin_and_environment(self):
        body=(Path(__file__).resolve().parents[1]/'PAL_CONTROL/PACKAGE_8_PRIVATE_TOOLCHAIN_MANIFEST.json').read_bytes()
        self.assertEqual(m.sha(body),m.TREE_SHA)
        self.assertEqual(len(json.loads(body)),894)
        env=m.private_environment()
        self.assertEqual(env['CLOUDSDK_CONFIG'],'/home/jvpanettiere/.config/gcloud')
        self.assertNotIn('NODE_OPTIONS',env)
        self.assertNotIn('LD_PRELOAD',env)

if __name__=='__main__': unittest.main()
