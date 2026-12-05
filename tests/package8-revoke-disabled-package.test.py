"""In-memory successor packaging and exact generated code checks; no cloud."""
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
import types
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('revoke_package',ROOT/'tools/package8-revoke-disabled-package.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


class PackageTests(unittest.TestCase):
    def test_actual_generated_runtime_loads_complete_pinned_dependency_graph_without_transport(self):
        p=m.packaging(); contents,_,_,_=p.bundle()
        bootstrap=types.ModuleType('generated_revoke_bootstrap')
        bootstrap.__file__=m.REMOTE+'/bootstrap.py'
        exec(compile(contents['bootstrap.py'],bootstrap.__file__,'exec'),bootstrap.__dict__)
        original=Path.read_bytes

        def read(path):
            prefix=m.REMOTE+'/'
            value=path.as_posix()
            if path.drive: value=value[len(path.drive):]
            if value.startswith(prefix):
                return contents[value[len(prefix):]]
            return original(path)

        with patch.object(Path,'read_bytes',read):
            base,flow,upload,transport,adapter=bootstrap.runtime(contents)
        self.assertEqual(flow.integration.NEXT,'revokeEmployeeLinkV1')
        self.assertEqual(adapter.EVIDENCE.as_posix(),m.REMOTE)
        self.assertEqual(set(flow.integration.COMPLETED_PINS),{'createEmployeeLinkPendingV1','approveEmployeeLinkV1'})
        self.assertEqual((adapter.MAX_COMMANDS,adapter.MAX_HTTP),(32,56))
        self.assertTrue(callable(flow.Once)); self.assertTrue(callable(base.directory))

    def test_deterministic_roundtrip_exact_new_root_and_no_source_or_decision(self):
        p=m.packaging(); one=p.bundle(); two=p.bundle()
        self.assertEqual(one,two)
        contents,expected,payload,receipt=one
        self.assertEqual(p.decode(payload,expected),contents)
        self.assertEqual(len(contents),28)
        self.assertNotIn('decision.json',contents); self.assertNotIn('source.zip',contents)
        manifest=json.loads(contents['dependencies.json'])
        self.assertEqual(manifest['tools/package8-revoke-disabled-contract.py'],list(m.CONTRACT))
        self.assertEqual(p.REMOTE,m.REMOTE); self.assertEqual(p.prepare.__defaults__,(m.OUT,))
        tree=ast.parse(contents['bootstrap.py'])
        namespaces={}
        for node in tree.body:
            if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
                if node.targets[0].id in ('DEPENDENCIES_SHA','RECEIPT_PIN'):
                    namespaces[node.targets[0].id]=ast.literal_eval(node.value)
        self.assertEqual(namespaces['DEPENDENCIES_SHA'],hashlib.sha256(contents['dependencies.json']).hexdigest())
        self.assertEqual(tuple(namespaces['RECEIPT_PIN']),receipt)
        runtimes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='runtime']
        self.assertEqual(len(runtimes),1)
        runtime=ast.unparse(runtimes[0])
        self.assertIn('contract.runtime()',runtime)
        self.assertIn("flow.integration.NEXT == 'revokeEmployeeLinkV1'",runtime)
        self.assertNotIn('approveEmployeeLinkV1',runtime)
        generated=p.transfer(contents,expected,payload,receipt)
        compile(generated,'transfer.py','exec')
        text=generated.decode()
        self.assertIn(m.REMOTE,text)
        self.assertIn('require(not os.path.lexists(ROOT))',text)
        self.assertIn('os.O_EXCL',text)
        self.assertIn('credentials=False executed=False source_copy=False',text)
        self.assertNotIn('print-access-token',text)

    def test_tampered_payload_manifest_and_dependency_fail_before_artifact_creation(self):
        p=m.packaging(); contents,expected,payload,_=p.bundle()
        bad=dict(expected); key='tools/package8-revoke-disabled-contract.py'; bad[key]=(1,'0'*64)
        with self.assertRaises(ValueError): p.decode(payload,bad)
        with self.assertRaises(ValueError): p.local(key,(1,'0'*64))
        with self.assertRaises(Exception): p.decode(payload+b'bad',expected)


if __name__=='__main__': unittest.main()
