"""Pure request-routing tests; no account, command or network execution."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from contextlib import ExitStack, redirect_stdout
import io

ROOT = Path(__file__).resolve().parents[1]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
m = load('refresh', ROOT/'tools/package8-sdk14-staging-refresh.py')
d = load('diag', ROOT/'tools/package8-disabled-readback-diagnostic.py')
c = load('check', ROOT/'tools/package8-disabled-postcheck.py')

class RefreshTests(unittest.TestCase):
    def scenario(self, status='NOT_FOUND', injected=False):
        calls = []
        def get(opener, url, token):
            self.assertIn(url, d.allowed_urls())
            calls.append(url)
            if injected and 'cloudfunctions' in url:
                return 'OK', {'serviceConfig': {'service': 'https://sensitive.invalid/token'}}
            return status, None
        stub = SimpleNamespace(**{k:getattr(d,k) for k in ('NAMES','PROJECT','NUMBER','REGION','bound_service','reconcile')}, get_json=get)
        lines, counts = m.collect(stub,c,None,'SENSITIVE_TEST_TOKEN')
        self.assertEqual(len(lines),7)
        self.assertNotIn('SENSITIVE_TEST_TOKEN', str(lines))
        self.assertNotIn('sensitive.invalid', str(lines))
        return calls, counts

    def test_absent_is_observation_without_iam_or_deploy(self):
        calls, counts = self.scenario()
        self.assertEqual(len(calls),14)
        self.assertEqual(counts['ABSENT'],7)

    def test_forbidden_is_not_absence(self):
        calls, counts = self.scenario('FORBIDDEN')
        self.assertEqual(counts['UNVERIFIABLE'],7)

    def test_untrusted_resource_cannot_redirect(self):
        calls, counts = self.scenario(injected=True)
        self.assertEqual(len(calls),14)
        self.assertEqual(counts['PARTIAL'],7)

    def test_helper_hashes_are_current(self):
        import hashlib
        for name, (size, digest) in m.PINS.items():
            data=(ROOT/'tools'/name).read_bytes()
            self.assertEqual(len(data),size)
            self.assertEqual(hashlib.sha256(data).hexdigest(),digest)

    def run_main(self, failure=None, invalid_value=False):
        """Real main/auth/collect orchestration, no actual command or HTTP call."""
        diag = load('fresh_diag', ROOT/'tools/package8-disabled-readback-diagnostic.py')
        calls = []
        sensitive = 'PRIVATE_UID_EMAIL_TOKEN_PATH'
        def fail(label):
            if failure == label:
                raise ValueError(sensitive)
        def command(args, cap):
            self.assertEqual(args[-1], '--project=pal-safety-hub-staging')
            self.assertEqual(sum(x.startswith('--project') for x in args), 1)
            self.assertFalse(any(x.startswith('--impersonate') for x in args))
            label = {'list':'ACCOUNT','get-value':'PROJECT','print-access-token':'TOKEN'}[args[2]]
            calls.append(label)
            if not invalid_value:
                fail(label)
            values = {'ACCOUNT': (diag.ACCOUNT+'\n').encode(), 'PROJECT': (diag.PROJECT+'\n').encode(), 'TOKEN': b'A'*30+b'\n'}
            return b'INVALID\n' if invalid_value and failure == label else values[label]
        def pinned(name):
            fail('LOAD_READBACK' if 'readback' in name else 'LOAD_POSTCHECK')
            return diag if 'readback' in name else c
        def get(opener, url, token):
            self.assertEqual(token, 'A'*30)
            self.assertIn(url,diag.allowed_urls())
            label = 'FUNCTION_GET' if 'cloudfunctions' in url else 'IAM_GET' if url.endswith(':getIamPolicy') else 'RUN_GET'
            calls.append(label); fail(label)
            return 'OK', {}
        original_reconcile = diag.reconcile
        def reconcile(*args):
            fail('RECONCILE'); return original_reconcile(*args)
        output = io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(patch.object(m.sys,'argv',['refresh','--read-only-seven-staging']))
            stack.enter_context(patch.object(m,'require_root',side_effect=lambda: fail('ROOT')))
            stack.enter_context(patch.object(m,'load_pinned',side_effect=pinned))
            stack.enter_context(patch.object(diag,'command',command))
            stack.enter_context(patch.object(diag,'get_json',get))
            stack.enter_context(patch.object(diag,'bound_service',side_effect=lambda value: fail('FUNCTION_LINK')))
            stack.enter_context(patch.object(diag,'reconcile',reconcile))
            stack.enter_context(patch.object(diag.urllib.request,'build_opener',side_effect=lambda *args: fail('OPENER')))
            with redirect_stdout(output):
                result = m.main()
            self.assertIs(diag.command,command)
        text = output.getvalue()
        self.assertNotIn(sensitive,text)
        self.assertNotIn('A'*30,text)
        return result,text,calls

    def test_actual_orchestration_faults_are_fixed_and_no_retry(self):
        labels = ('ROOT','LOAD_READBACK','LOAD_POSTCHECK','ACCOUNT','PROJECT','TOKEN','OPENER','FUNCTION_GET','FUNCTION_LINK','RUN_GET','IAM_GET','RECONCILE')
        for label in labels:
            with self.subTest(label=label):
                result,text,calls = self.run_main(label)
                self.assertEqual(result,1)
                self.assertEqual(text,f'P8_SDK14_REFRESH_FAILURE_STAGE={label}\nP8_SDK14_REFRESH_STOP|READ_ONLY\n')
                self.assertLessEqual(calls.count('TOKEN'),1)
                for request in ('FUNCTION_GET','RUN_GET','IAM_GET'):
                    self.assertLessEqual(calls.count(request),1)

    def test_context_value_rejection_has_same_fixed_stage(self):
        for label in ('ACCOUNT','PROJECT','TOKEN'):
            with self.subTest(label=label):
                result,text,calls=self.run_main(label,invalid_value=True)
                self.assertEqual(result,1)
                self.assertIn('FAILURE_STAGE='+label,text)
                self.assertNotIn('FUNCTION_GET',calls)

    def test_success_preserves_exact_command_and_request_counts(self):
        result,text,calls=self.run_main()
        self.assertEqual(result,0)
        self.assertEqual(calls[:3],['ACCOUNT','PROJECT','TOKEN'])
        self.assertEqual(len(calls),24)
        self.assertEqual(text.count('P8_READBACK_RESOURCE|'),7)
        self.assertIn('CONFORMING=0|DRIFT=7|PARTIAL=0|ABSENT=0|UNVERIFIABLE=0',text)
        self.assertTrue(text.endswith('P8_SDK14_REFRESH_COMPLETE\n'))

    def test_project_scope_does_not_import_ambient_configuration(self):
        # A wrong ambient default cannot redirect exact API URLs/CLI flags.
        # The unchanged helper passes a minimal environment, not os.environ.
        import inspect
        self.assertIn("env = {'HOME': str(HOME), 'PATH': '/usr/bin:/bin', 'CLOUDSDK_CORE_DISABLE_PROMPTS': '1'}", inspect.getsource(d.command))
        with patch.dict(m.os.environ, {'CLOUDSDK_CORE_PROJECT':'wrong-project', 'CLOUDSDK_ACTIVE_CONFIG_NAME':'wrong-config', 'CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT':'unapproved'}, clear=False):
            result,text,calls=self.run_main()
        self.assertEqual(result,0)
        self.assertEqual(calls[:3],['ACCOUNT','PROJECT','TOKEN'])
        self.assertNotIn('wrong-project',text)
        self.assertNotIn('unapproved',text)

if __name__ == '__main__':
    unittest.main()
