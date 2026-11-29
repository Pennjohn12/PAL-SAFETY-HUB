"""Seventh capsule checks; saved Linux loaders mocked, no cloud execution."""
import builtins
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
spec=importlib.util.spec_from_file_location('field_package',ROOT/'tools/package8-field-disabled-package.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class Package(unittest.TestCase):
    def test_closed_deterministic_capsule(self):
        p=m.packaging(); capsule=p.bundle(); self.assertEqual(capsule,p.bundle())
        contents,expected,payload,_=capsule
        self.assertEqual(len(contents),34); self.assertEqual(p.decode(payload,expected),contents)
        manifest=json.loads(contents['dependencies.json']); self.assertEqual(len(manifest),32)
        self.assertEqual(manifest['tools/package8-field-disabled-contract.py'],list(m.CONTRACT))
        self.assertEqual(manifest['tools/package8-center-disabled-contract.py'],[7505,'9f78838674332751335de42480d55192c081234f7764dfe294efecd34b5d5f3a'])
        for name in ('source.zip','decision.json','attempt.claim'): self.assertNotIn(name,contents)
        transfer=p.transfer(*capsule); compile(transfer,'transfer.py','exec')
        self.assertIn(m.REMOTE,transfer.decode()); self.assertIn('os.O_EXCL',transfer.decode())
        self.assertNotIn('print-access-token',transfer.decode())
        for number in ('Fourth','Fifth','Sixth'):
            for kind in ('Run','Policy'): self.assertIn('preserve'+number+kind,contents['bootstrap.py'].decode())

    def graph(self,deny=False):
        contents=m.packaging().bundle()[0]
        bootstrap=types.ModuleType('field_bootstrap'); bootstrap.__file__=m.REMOTE+'/bootstrap.py'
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
            for target in ('resume','center','field'):
                if filename.endswith('/tools/package8-'+target+'-disabled-contract.py'):
                    calls.append(target)
                    def saved(target=target):
                        if deny and target=='field': raise ValueError('private saved-file error')
                        return {'before':{},'run':{},'policy':{}}
                    namespace['prior']=saved
        return bootstrap,contents,read,definitions,calls

    def test_generated_graph_budgets_and_three_preservation_layers(self):
        bootstrap,contents,read,definitions,calls=self.graph()
        with patch.object(Path,'read_bytes',read),patch.object(builtins,'exec',definitions):
            _,flow,_,_,adapter=bootstrap.runtime(contents)
        for target in ('resume','center','field'): self.assertIn(target,calls)
        self.assertEqual(flow.integration.NEXT,'submitLinkedEmployeeFieldFormV2')
        self.assertEqual(len(flow.integration.COMPLETED_PINS),6)
        self.assertEqual(flow.integration.COMPLETED_PINS['getMyLinkedEmployeeCenterV2'],'60d01652f3eef21ad3e10062462ac7011776b739942c0a3b16600283aae0a74c')
        self.assertEqual(adapter.EVIDENCE.as_posix(),m.REMOTE)
        self.assertEqual((adapter.MAX_COMMANDS,adapter.MAX_HTTP),(32,56))
        self.assertEqual(flow.Once.run.__globals__['MAX_POLLS'],28)
        for target in ('fourth','fifth','sixth'): self.assertTrue(hasattr(adapter.Adapter,'preserve_'+target))
        retain=next(t.retain for t in adapter.Adapter.__mro__ if 'retain' in vars(t))
        self.assertEqual(retain.__globals__['REMOTE'].as_posix(),m.REMOTE)
        with self.assertRaises(ValueError): flow.integration.identity('getMyLinkedEmployeeCenterV2')

    def test_loader_failure_before_credentials_or_https(self):
        bootstrap,contents,read,definitions,_=self.graph(True); out=io.StringIO()
        with patch.object(Path,'read_bytes',read),patch.object(builtins,'exec',definitions), \
             patch.object(bootstrap,'load',return_value=(contents,b'',{},None,32)), \
             patch.object(subprocess,'Popen',side_effect=AssertionError('credentials forbidden')), \
             patch.object(http.client,'HTTPSConnection',side_effect=AssertionError('network forbidden')), \
             patch.object(bootstrap.sys,'stdout',out):
            result=bootstrap.main(['--update-approved-next-once','--bootstrap-sha256','a'*64,'--decision-sha256','b'*64])
        self.assertEqual(result,1); self.assertEqual(out.getvalue(),'P8_NEXT_BOOTSTRAP_STOP preserve=True retry=False\n')

if __name__=='__main__': unittest.main()
