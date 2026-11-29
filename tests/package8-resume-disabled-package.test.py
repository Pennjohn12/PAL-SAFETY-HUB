"""Deterministic fifth capsule and definition graph; all IO stays mocked."""
import builtins
import hashlib
import http.client
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('fifth_packaging',ROOT/'tools/package8-resume-disabled-package.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class Package(unittest.TestCase):
    def test_deterministic_capsule_all_pins_no_source_or_decision(self):
        p=m.packaging(); one=p.bundle(); self.assertEqual(one,p.bundle())
        contents,expected,payload,_=one
        self.assertEqual(len(contents),32); self.assertEqual(p.decode(payload,expected),contents)
        manifest=json.loads(contents['dependencies.json']); self.assertEqual(len(manifest),30)
        self.assertEqual(manifest['tools/package8-resume-disabled-contract.py'],list(m.CONTRACT))
        self.assertEqual(manifest['tools/package8-next-preservation-read.py'],list(m.CORE))
        for forbidden in ('source.zip','decision.json','attempt.claim'): self.assertNotIn(forbidden,contents)
        transfer=p.transfer(*one); compile(transfer,'transfer.py','exec')
        self.assertIn(m.REMOTE,transfer.decode()); self.assertIn('os.O_EXCL',transfer.decode())
        self.assertNotIn('print-access-token',transfer.decode())
        self.assertIn('preserveFourthRun',contents['bootstrap.py'].decode())
        self.assertIn('preserveFourthPolicy',contents['bootstrap.py'].decode())

    def test_generated_runtime_graph_with_synthetic_saved_loader_only(self):
        p=m.packaging(); contents,_,_,_=p.bundle()
        bootstrap=types.ModuleType('fifth_bootstrap'); bootstrap.__file__=m.REMOTE+'/bootstrap.py'
        exec(compile(contents['bootstrap.py'],bootstrap.__file__,'exec'),bootstrap.__dict__)
        original_read=Path.read_bytes; original_exec=builtins.exec; calls=[]
        def read(path):
            value=path.as_posix()
            if path.drive: value=value[len(path.drive):]
            prefix=m.REMOTE+'/'
            return contents[value[len(prefix):]] if value.startswith(prefix) else original_read(path)
        def definitions(code,namespace=None,local=None):
            original_exec(code,namespace,local)
            if getattr(code,'co_filename','').replace('\\','/').endswith('/tools/package8-resume-disabled-contract.py'):
                calls.append('synthetic_saved_loader')
                # Only mock the independently tested saved-file loader. No
                # credential/transport/source function is invoked by this test.
                namespace['prior']=lambda:{'before':{},'run':{},'policy':{}}
        with patch.object(Path,'read_bytes',read),patch.object(builtins,'exec',definitions):
            _,flow,_,_,adapter=bootstrap.runtime(contents)
        self.assertEqual(calls,['synthetic_saved_loader'])
        self.assertEqual(flow.integration.NEXT,'resumeMyEmployeeLinkOperationV1')
        self.assertEqual(adapter.EVIDENCE.as_posix(),m.REMOTE)
        self.assertEqual((adapter.MAX_COMMANDS,adapter.MAX_HTTP),(32,56))
        self.assertEqual(flow.Once.run.__globals__['MAX_POLLS'],36)
        self.assertEqual(len(flow.integration.COMPLETED_PINS),4)
        self.assertEqual(flow.integration.COMPLETED_PINS['relinkEmployeeIdentityV1'],
            '3b347d2641b3a28afc85486529e28f7a8196674b51a7f0b27901bf3dc03268b5')
        self.assertTrue(hasattr(adapter.Adapter,'retain')); self.assertTrue(hasattr(adapter.Adapter,'preserve_fourth'))
        retain=next(t.retain for t in adapter.Adapter.__mro__ if 'retain' in vars(t))
        self.assertEqual(retain.__globals__['REMOTE'].as_posix(),m.REMOTE)
        with self.assertRaises(ValueError): flow.integration.identity('relinkEmployeeIdentityV1')
        self.assertEqual(hashlib.sha256(contents['tools/package8-resume-disabled-contract.py']).hexdigest(),m.CONTRACT[1])

    def test_saved_evidence_failure_stops_bootstrap_before_credentials_or_network(self):
        p=m.packaging(); contents,_,_,_=p.bundle()
        bootstrap=types.ModuleType('fifth_failed_evidence_bootstrap'); bootstrap.__file__=m.REMOTE+'/bootstrap.py'
        exec(compile(contents['bootstrap.py'],bootstrap.__file__,'exec'),bootstrap.__dict__)
        original_read=Path.read_bytes; original_exec=builtins.exec
        def read(path):
            value=path.as_posix()
            if path.drive: value=value[len(path.drive):]
            prefix=m.REMOTE+'/'
            return contents[value[len(prefix):]] if value.startswith(prefix) else original_read(path)
        def definitions(code,namespace=None,local=None):
            original_exec(code,namespace,local)
            if getattr(code,'co_filename','').replace('\\','/').endswith('/tools/package8-resume-disabled-contract.py'):
                def denied(): raise ValueError('private arbitrary saved-file error')
                namespace['prior']=denied
        out=io.StringIO()
        with patch.object(Path,'read_bytes',read),patch.object(builtins,'exec',definitions), \
             patch.object(bootstrap,'load',return_value=(contents,b'',{},None,30)), \
             patch.object(subprocess,'Popen',side_effect=AssertionError('credential command forbidden')), \
             patch.object(http.client,'HTTPSConnection',side_effect=AssertionError('network forbidden')), \
             patch.object(bootstrap.sys,'stdout',out):
            result=bootstrap.main(['--update-approved-next-once','--bootstrap-sha256','a'*64,'--decision-sha256','b'*64])
        self.assertEqual(result,1)
        self.assertEqual(out.getvalue(),'P8_NEXT_BOOTSTRAP_STOP preserve=True retry=False\n')

if __name__=='__main__': unittest.main()
