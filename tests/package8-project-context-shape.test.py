import ast
import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('probe',ROOT/'tools/package8-project-context-shape.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


class Proc:
    def __init__(self,data,rc=0): self.stdout=io.BytesIO(data); self.rc=rc; self.terminated=False
    def __enter__(self): return self
    def __exit__(self,*args): pass
    def wait(self,timeout): return self.rc
    def terminate(self): self.terminated=True


class Tests(unittest.TestCase):
    def test_every_shape(self):
        cases={m.PROJECT+b'\n':'STAGING_LF',m.PROJECT:'STAGING_NO_LF',m.PROJECT+b'\r\n':'STAGING_CRLF',
               b'(unset)\n':'UNSET_LF',b'(unset)':'UNSET_NO_LF',b'(unset)\r\n':'UNSET_CRLF',
               b'':'EMPTY',b'\n':'LF_ONLY',b'\r\n':'CRLF_ONLY',b'private':'OTHER'}
        self.assertEqual({m.shape(k) for k in cases},set(cases.values()))
        for value,expected in cases.items(): self.assertEqual(m.shape(value),expected)

    def test_exact_command_environment_and_fixed_result(self):
        process=Proc(b'(unset)')
        with patch.object(m.subprocess,'Popen',return_value=process) as popen:
            result=m.probe()
        args=popen.call_args.args[0]; env=popen.call_args.kwargs['env']
        self.assertEqual(args[-3:],['config','get-value','project'])
        self.assertEqual(args[:5],['/usr/bin/timeout','--signal=TERM','--kill-after=5s','30s',m.GCLOUD])
        self.assertNotIn('CLOUDSDK_CORE_PROJECT',env)
        self.assertEqual(result,('RC_ZERO','7',hashlib.sha256(b'(unset)').hexdigest(),'UNSET_NO_LF'))

    def test_nonzero_and_oversize(self):
        with patch.object(m.subprocess,'Popen',return_value=Proc(b'private',7)):
            self.assertEqual(m.probe()[0],'RC_NONZERO')
        process=Proc(b'x'*(m.CAP+1))
        with patch.object(m.subprocess,'Popen',return_value=process):
            self.assertEqual(m.probe(),('RC_NONZERO','OVERSIZE','UNAVAILABLE','OTHER'))
        self.assertTrue(process.terminated)

    def test_main_buffers_no_raw_value_and_argument_gate(self):
        for argv,expected in [(['probe'],'ARGUMENT'),(['probe','--read-only-project-shape'],'COMPLETE')]:
            out=io.StringIO()
            with patch.object(m.sys,'argv',argv),patch.object(m,'probe',return_value=('RC_ZERO','7','digest','OTHER')),contextlib.redirect_stdout(out):
                result=m.main()
            self.assertIn(expected,out.getvalue()); self.assertNotIn('private',out.getvalue())
            self.assertEqual(result,1 if expected=='ARGUMENT' else 0)

    def test_static_no_token_network_or_mutation(self):
        source=(ROOT/'tools/package8-project-context-shape.py').read_text(); tree=ast.parse(source)
        for phrase in ('print-access-token','urllib','requests',"'config', 'set'","'config', 'unset'",'CLOUDSDK_CORE_PROJECT'):
            self.assertNotIn(phrase,source)
        self.assertFalse({'write','write_text','write_bytes','unlink','remove','mkdir'} &
                         {getattr(n.func,'attr','') for n in ast.walk(tree) if isinstance(n,ast.Call)})


if __name__=='__main__': unittest.main()
