"""Generated retry capsule/runtime provenance. No cloud/credential/decision IO."""
import hashlib
import importlib.util
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('retry_packaging',ROOT/'tools/package8-revoke-retry-package.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


class Packaging(unittest.TestCase):
    def test_deterministic_capsule_no_source_decision_and_old_pins_retained(self):
        p=m.packaging(); one=p.bundle(); self.assertEqual(one,p.bundle())
        contents,expected,payload,receipt=one
        self.assertEqual(len(contents),29); self.assertEqual(p.decode(payload,expected),contents)
        for name in ('decision.json','source.zip'): self.assertNotIn(name,contents)
        manifest=json.loads(contents['dependencies.json'])
        self.assertEqual(manifest['tools/package8-revoke-retry-contract.py'],list(m.CONTRACT))
        self.assertEqual(manifest['tools/package8-revoke-disabled-contract.py'],
            [6334,'13521332695920fb5f8d8a0c5255e3e987263b247209feb0537428f8a66457b0'])
        self.assertEqual(p.prepare.__defaults__,(m.OUT,))
        transfer=p.transfer(*one); compile(transfer,'transfer.py','exec')
        self.assertIn(m.REMOTE,transfer.decode()); self.assertIn('os.O_EXCL',transfer.decode())
        self.assertNotIn('print-access-token',transfer.decode())

    def test_actual_generated_runtime_all_dependencies_no_transport_invocation(self):
        p=m.packaging(); contents,_,_,_=p.bundle()
        bootstrap=types.ModuleType('generated_retry_bootstrap'); bootstrap.__file__=m.REMOTE+'/bootstrap.py'
        exec(compile(contents['bootstrap.py'],bootstrap.__file__,'exec'),bootstrap.__dict__)
        original=Path.read_bytes
        def read(path):
            value=path.as_posix()
            if path.drive: value=value[len(path.drive):]
            prefix=m.REMOTE+'/'
            return contents[value[len(prefix):]] if value.startswith(prefix) else original(path)
        with patch.object(Path,'read_bytes',read):
            _,flow,_,_,adapter=bootstrap.runtime(contents)
        self.assertEqual(flow.integration.NEXT,'revokeEmployeeLinkV1')
        self.assertEqual(adapter.EVIDENCE.as_posix(),m.REMOTE)
        self.assertEqual((adapter.MAX_COMMANDS,adapter.MAX_HTTP),(32,56))
        self.assertEqual(flow.integration.plan.TARGET_PIN,'0aed5a5f3850c647dadef7f5deacff2dbd4e445e268b61a293acc3c5b6c06178')
        self.assertEqual(set(flow.integration.COMPLETED_PINS),{'createEmployeeLinkPendingV1','approveEmployeeLinkV1'})
        with self.assertRaises(ValueError): flow.integration.identity('approveEmployeeLinkV1')
        self.assertEqual(hashlib.sha256(contents['tools/package8-revoke-retry-contract.py']).hexdigest(),m.CONTRACT[1])


if __name__=='__main__': unittest.main()
