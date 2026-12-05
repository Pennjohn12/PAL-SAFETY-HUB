"""New capsule safety/graph checks; synthetic loader mocks, no cloud/filesystem IO."""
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
spec=importlib.util.spec_from_file_location('center_packaging',ROOT/'tools/package8-center-disabled-package.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class Package(unittest.TestCase):
    def test_closed_deterministic_capsule_pins_all_predecessors_no_decision_or_source(self):
        p=m.packaging(); one=p.bundle(); self.assertEqual(one,p.bundle())
        contents,expected,payload,_=one
        self.assertEqual(len(contents),33); self.assertEqual(p.decode(payload,expected),contents)
        manifest=json.loads(contents['dependencies.json']); self.assertEqual(len(manifest),31)
        self.assertEqual(manifest['tools/package8-center-disabled-contract.py'],list(m.CONTRACT))
        self.assertEqual(manifest['tools/package8-resume-disabled-contract.py'],
            [10453,'8d8804562a0d9b5f2b16967bca11252e002f6fe3b16117612b79d38204ce2c0b'])
        for name in ('source.zip','decision.json','attempt.claim'): self.assertNotIn(name,contents)
        transfer=p.transfer(*one); compile(transfer,'transfer.py','exec')
        self.assertIn(m.REMOTE,transfer.decode()); self.assertIn('os.O_EXCL',transfer.decode())
        self.assertNotIn('print-access-token',transfer.decode())
        for name in ('preserveFourthRun','preserveFourthPolicy','preserveFifthRun','preserveFifthPolicy'):
            self.assertIn(name,contents['bootstrap.py'].decode())

    def graph(self,deny=False):
        p=m.packaging(); contents,_,_,_=p.bundle()
        bootstrap=types.ModuleType('center_bootstrap'); bootstrap.__file__=m.REMOTE+'/bootstrap.py'
        exec(compile(contents['bootstrap.py'],bootstrap.__file__,'exec'),bootstrap.__dict__)
        original_read=Path.read_bytes; original_exec=builtins.exec; calls=[]
        def read(path):
            value=path.as_posix()
            if path.drive: value=value[len(path.drive):]
            prefix=m.REMOTE+'/'
            return contents[value[len(prefix):]] if value.startswith(prefix) else original_read(path)
        def definitions(code,namespace=None,local=None):
            original_exec(code,namespace,local)
            filename=getattr(code,'co_filename','').replace('\\','/')
            if filename.endswith('/tools/package8-resume-disabled-contract.py'):
                calls.append('synthetic_fourth_saved_loader')
                namespace['prior']=lambda:{'before':{},'run':{},'policy':{}}
            if filename.endswith('/tools/package8-center-disabled-contract.py'):
                calls.append('synthetic_fifth_saved_loader')
                def saved():
                    if deny: raise ValueError('arbitrary private saved-file error')
                    return {'before':{},'run':{},'policy':{}}
                namespace['prior']=saved
        return bootstrap,contents,read,definitions,calls

    def test_actual_generated_definition_graph_budgets_retention_and_preservation_layers(self):
        bootstrap,contents,read,definitions,calls=self.graph()
        with patch.object(Path,'read_bytes',read),patch.object(builtins,'exec',definitions):
            _,flow,_,_,adapter=bootstrap.runtime(contents)
        self.assertIn('synthetic_fifth_saved_loader',calls); self.assertIn('synthetic_fourth_saved_loader',calls)
        self.assertEqual(flow.integration.NEXT,'getMyLinkedEmployeeCenterV2')
        self.assertEqual(len(flow.integration.COMPLETED_PINS),5)
        self.assertEqual(flow.integration.COMPLETED_PINS['resumeMyEmployeeLinkOperationV1'],
            'ae2914a083e6760a086862828d5e3efe934fd075b783967ecbbb61fd251499e5')
        self.assertEqual(adapter.EVIDENCE.as_posix(),m.REMOTE)
        self.assertEqual((adapter.MAX_COMMANDS,adapter.MAX_HTTP),(32,56))
        self.assertEqual(flow.Once.run.__globals__['MAX_POLLS'],32)
        self.assertTrue(hasattr(adapter.Adapter,'preserve_fourth')); self.assertTrue(hasattr(adapter.Adapter,'preserve_fifth'))
        retain=next(t.retain for t in adapter.Adapter.__mro__ if 'retain' in vars(t))
        self.assertEqual(retain.__globals__['REMOTE'].as_posix(),m.REMOTE)
        with self.assertRaises(ValueError): flow.integration.identity('submitLinkedEmployeeFieldFormV2')

    def test_saved_loader_failure_stops_before_any_credential_process_or_https(self):
        bootstrap,contents,read,definitions,_=self.graph(deny=True); out=io.StringIO()
        with patch.object(Path,'read_bytes',read),patch.object(builtins,'exec',definitions), \
             patch.object(bootstrap,'load',return_value=(contents,b'',{},None,31)), \
             patch.object(subprocess,'Popen',side_effect=AssertionError('credentials forbidden')), \
             patch.object(http.client,'HTTPSConnection',side_effect=AssertionError('network forbidden')), \
             patch.object(bootstrap.sys,'stdout',out):
            result=bootstrap.main(['--update-approved-next-once','--bootstrap-sha256','a'*64,'--decision-sha256','b'*64])
        self.assertEqual(result,1); self.assertEqual(out.getvalue(),'P8_NEXT_BOOTSTRAP_STOP preserve=True retry=False\n')

if __name__=='__main__': unittest.main()
