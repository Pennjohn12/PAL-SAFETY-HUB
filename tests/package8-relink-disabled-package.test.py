"""Generated fourth-target capsule and actual definition-only runtime."""
import hashlib
import importlib.util
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('fourth_packaging',ROOT/'tools/package8-relink-disabled-package.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class Package(unittest.TestCase):
    def test_deterministic_complete_capsule_and_no_decision_or_source(self):
        p=m.packaging(); one=p.bundle(); self.assertEqual(one,p.bundle())
        contents,pins,payload,receipt=one
        self.assertEqual(len(contents),30); self.assertEqual(p.decode(payload,pins),contents)
        manifest=json.loads(contents['dependencies.json'])
        self.assertEqual(len(manifest),28)
        self.assertEqual(manifest['tools/package8-relink-bound-contract.py'],list(m.BOUND))
        self.assertEqual(manifest['tools/package8-relink-disabled-contract.py'],list(m.PURE))
        self.assertNotIn('decision.json',contents); self.assertNotIn('source.zip',contents)
        self.assertEqual(p.prepare.__defaults__,(m.OUT,))
        transfer=p.transfer(*one); compile(transfer,'transfer.py','exec')
        self.assertIn(m.REMOTE,transfer.decode()); self.assertIn('os.O_EXCL',transfer.decode())
        self.assertNotIn('print-access-token',transfer.decode())

    def test_actual_generated_runtime_protects_three_and_retains_every_response(self):
        p=m.packaging(); contents,_,_,_=p.bundle()
        bootstrap=types.ModuleType('fourth_bootstrap'); bootstrap.__file__=m.REMOTE+'/bootstrap.py'
        exec(compile(contents['bootstrap.py'],bootstrap.__file__,'exec'),bootstrap.__dict__)
        original=Path.read_bytes
        def read(path):
            value=path.as_posix()
            if path.drive: value=value[len(path.drive):]
            prefix=m.REMOTE+'/'
            return contents[value[len(prefix):]] if value.startswith(prefix) else original(path)
        with patch.object(Path,'read_bytes',read):
            _,flow,_,_,adapter=bootstrap.runtime(contents)
        self.assertEqual(flow.integration.NEXT,'relinkEmployeeIdentityV1')
        self.assertEqual(adapter.EVIDENCE.as_posix(),m.REMOTE)
        self.assertEqual((adapter.MAX_COMMANDS,adapter.MAX_HTTP),(32,56))
        self.assertEqual(set(flow.integration.COMPLETED_PINS),{'createEmployeeLinkPendingV1','approveEmployeeLinkV1','revokeEmployeeLinkV1'})
        self.assertEqual(flow.integration.COMPLETED_PINS['revokeEmployeeLinkV1'],
            '3f4a78d00da280e1ed109a2aeaf89f064775b0b5b27f1fdfaa5a189eedbe8aed')
        self.assertEqual(flow.integration.plan.prepare_request.__name__,'request')
        self.assertTrue(hasattr(adapter.Adapter,'retain'))
        self.assertEqual(Path(adapter.Adapter.collect.__code__.co_filename).as_posix(),m.REMOTE+'/tools/package8-relink-bound-contract.py')
        with self.assertRaises(ValueError): flow.integration.identity('revokeEmployeeLinkV1')
        self.assertEqual(hashlib.sha256(contents['tools/package8-relink-bound-contract.py']).hexdigest(),m.BOUND[1])

if __name__=='__main__': unittest.main()
