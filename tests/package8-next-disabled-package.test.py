"""Local bundle/decoder/bootstrap tests; never executes a generated transfer."""
import ast
import base64
import contextlib
import copy
import gzip
import importlib.util
import io
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

REPO=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,REPO/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

m=load('next_package','tools/package8-next-disabled-package.py')


class PackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contents,cls.expected,cls.payload,cls.receipt_pin=m.bundle()

    def bootstrap(self):
        b=types.ModuleType('next_bootstrap'); b.__file__=m.REMOTE+'/bootstrap.py'
        exec(compile(self.contents['bootstrap.py'],b.__file__,'exec'),b.__dict__)
        return b

    def test_bundle_is_deterministic_and_all_exact_files_decode_without_source_or_decision(self):
        self.assertEqual(m.bundle(),(self.contents,self.expected,self.payload,self.receipt_pin))
        self.assertEqual(m.decode(self.payload,self.expected),self.contents)
        self.assertNotIn('source.zip',self.expected); self.assertNotIn('decision.json',self.expected)
        self.assertEqual(set(self.expected),set(m.dependencies())|{'dependencies.json','bootstrap.py'})
        deps=json.loads(self.contents['dependencies.json'])
        self.assertEqual(set(deps),set(m.dependencies()))
        for name,raw in self.contents.items():
            self.assertEqual(m.pin(raw),self.expected[name])
            if name.endswith('.py'): compile(raw,name,'exec')

    def test_decoder_rejects_corruption_wrong_set_bad_base64_duplicate_and_traversal(self):
        encoded={name:base64.b64encode(raw).decode() for name,raw in self.contents.items()}
        mutations=(lambda d:d.pop('bootstrap.py'),lambda d:d.update(extra='eA=='),
                   lambda d:d.update({'bootstrap.py':'not base64'}),
                   lambda d:d.update({'bootstrap.py':base64.b64encode(b'changed').decode()}))
        for mutate in mutations:
            values=copy.deepcopy(encoded); mutate(values)
            with self.assertRaises(Exception): m.decode(gzip.compress(m.canonical(values),mtime=0),self.expected)
        with self.assertRaises(Exception): m.decode(self.payload[:-5],self.expected)
        duplicate=gzip.compress(b'{"x":"eA==","x":"eA=="}',mtime=0)
        with self.assertRaises(ValueError): m.decode(duplicate,{'x':m.pin(b'x')})
        for name in ('../escape','/absolute','tools/../escape','C:/escape','tools\\escape'):
            with self.assertRaises(ValueError):
                m.decode(gzip.compress(m.canonical({name:'eA=='}),mtime=0),{name:m.pin(b'x')})

    def test_generated_transfer_only_creates_exact_private_files_and_never_executes_definitions(self):
        raw=m.transfer(self.contents,self.expected,self.payload,self.receipt_pin)
        tree=ast.parse(raw)
        calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call)]
        identifiers={n.func.id for n in calls if isinstance(n.func,ast.Name)}
        self.assertNotIn('exec',identifiers); self.assertNotIn('eval',identifiers)
        text=raw.decode()
        for prohibited in ('subprocess','HTTPSConnection','print-access-token','rmtree','unlink(','.extract','decision.json\':'):
            self.assertNotIn(prohibited,text)
        for required in ('O_EXCL','O_NOFOLLOW','0o600','0o700','fsync','not os.path.lexists(ROOT)',
                         'inventory(EXPECTED)','credentials=False executed=False source_copy=False'):
            self.assertIn(required,text)
        self.assertIn('readonly-managed-source-bytes-6dcf5a2-result.json',text)

    def test_runtime_dependency_closure_loads_from_the_exact_bundle_without_cloud_calls(self):
        b=self.bootstrap(); original=Path.read_bytes
        def read_bytes(path):
            text=path.as_posix()
            # Model Linux absolute capsule paths on this Windows test host,
            # including the drive-prefixed result of local Path.resolve().
            for prefix in (b.ROOT.as_posix()+'/',b.ROOT.resolve().as_posix()+'/'):
                if text.startswith(prefix): return self.contents[text[len(prefix):]]
            return original(path)
        with patch.object(Path,'read_bytes',read_bytes):
            base,flow,upload,transport,adapter=b.runtime(self.contents)
            self.assertEqual(flow.integration.identity(),'projects/pal-safety-hub-staging/locations/us-central1/functions/approveEmployeeLinkV1')
            self.assertEqual(adapter.EVIDENCE,b.ROOT)
            self.assertEqual(transport.ROOT,b.PARENT)
            payload=(REPO/'output/package8-script-policy-3139c79/source.zip').read_bytes()
            self.assertEqual(flow.integration.plan.corrected.content(payload)['reviewedSourceZipSha256'],b.ARCHIVE_PIN[1])
            self.assertTrue(callable(base.read_pinned)); self.assertTrue(callable(upload.parse))

    def test_verify_mode_loads_no_runtime_and_uses_no_credentials(self):
        b=self.bootstrap(); output=io.StringIO()
        with patch.object(b,'load',return_value=(self.contents,b'zip',{},None,len(self.contents)-2)) as checked, \
             patch.object(b,'runtime',side_effect=AssertionError('must not run dependencies')) as runtime,contextlib.redirect_stdout(output):
            code=b.main(['--verify-capsule-only','--bootstrap-sha256',self.expected['bootstrap.py'][1]])
        self.assertEqual(code,0); checked.assert_called_once(); runtime.assert_not_called()
        self.assertIn('credentials=False source_executed=False build=False',output.getvalue())

    def test_main_rejects_bad_arguments_and_missing_update_decision_without_runtime(self):
        b=self.bootstrap()
        for args in ([],['--update-approved-next-once'],['--verify-capsule-only','--wrong','0'*64]):
            with patch.object(b,'load') as checked,contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(b.main(args),1); checked.assert_not_called()
        with patch.object(b,'load',side_effect=FileNotFoundError('sensitive token/path')), \
             patch.object(b,'runtime') as runtime,contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(b.main(['--update-approved-next-once','--bootstrap-sha256','0'*64,'--decision-sha256','0'*64]),1)
        runtime.assert_not_called(); self.assertNotIn('sensitive',output.getvalue())

    def test_update_output_is_fixed_and_token_clears_on_failure(self):
        b=self.bootstrap(); state=types.SimpleNamespace(cli=4,http=1,patch_attempts=0,
            last_route='sensitive token/path',last_http_status='sensitive',cleared=False)
        state.clear_token=lambda:setattr(state,'cleared',True)
        fake_adapter=types.SimpleNamespace(Adapter=lambda *args:state)
        fake_flow=types.SimpleNamespace(Once=lambda:types.SimpleNamespace(run=lambda *args:{'status':'STOP','phase':'sensitive token/path','secret':'SENSITIVE'}))
        with patch.object(b,'load',return_value=(self.contents,b'zip',{}, {},1)), \
             patch.object(b,'runtime',return_value=(None,fake_flow,None,None,fake_adapter)),contextlib.redirect_stdout(io.StringIO()) as output:
            code=b.main(['--update-approved-next-once','--bootstrap-sha256','0'*64,'--decision-sha256','0'*64])
        self.assertEqual(code,1); self.assertTrue(state.cleared)
        self.assertNotIn('sensitive',output.getvalue()); self.assertNotIn('SENSITIVE',output.getvalue())
        self.assertIn('PHASE|LOCAL',output.getvalue()); self.assertIn('HTTP_STATUS|NONE',output.getvalue())

    def test_private_file_and_inventory_guards_remain_in_actual_bootstrap(self):
        b=self.bootstrap()
        text=self.contents['bootstrap.py'].decode()
        for required in ('O_NOFOLLOW','O_NONBLOCK','0o600','0o700','st_uid==os.getuid()',
            'st_mtime_ns','st_ctime_ns','seen==names','decision.json','RECEIPT_DIGEST'):
            self.assertIn(required,text)
        self.assertEqual(b.DEPENDENCIES_SHA,m.pin(self.contents['dependencies.json'])[1])
        self.assertEqual(tuple(b.RECEIPT_PIN),self.receipt_pin)
        self.assertEqual(b.ROOT.as_posix(),m.REMOTE)

    def test_actual_verify_loader_checks_every_file_and_corruption_stops_before_runtime(self):
        b=self.bootstrap(); files={b.ROOT/name:raw for name,raw in self.contents.items()}
        files[b.ARCHIVE]=(REPO/'output/package8-script-policy-3139c79/source.zip').read_bytes()
        receipt=json.loads((REPO/'PAL_CONTROL/PACKAGE_8_MANAGED_SOURCE_BYTES_RESULT_2026_10_21.json').read_bytes())['record']
        files[b.BYTE_RECEIPT]=m.canonical(receipt)+b'\n'; checked=[]
        def stat_file(path,*args,**kwargs):
            if path not in files: raise FileNotFoundError('sensitive missing path')
            return types.SimpleNamespace(st_size=len(files[path]))
        def read(path,pin):
            checked.append(path); value=files[path]
            if m.pin(value)!=tuple(pin): raise ValueError('sensitive hash error')
            return value
        with patch.object(Path,'lstat',stat_file),patch.object(b,'checked',side_effect=read), \
             patch.object(b,'directory'),patch.object(b,'inventory'),patch.object(b,'runtime') as runtime:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(b.main(['--verify-capsule-only','--bootstrap-sha256',self.expected['bootstrap.py'][1]]),0)
            self.assertEqual(set(checked),set(files)); runtime.assert_not_called()
            files[b.ROOT/'tools/package8-next-disabled-cloud-adapter.py']+=b'corrupt'
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(b.main(['--verify-capsule-only','--bootstrap-sha256',self.expected['bootstrap.py'][1]]),1)
            runtime.assert_not_called(); self.assertNotIn('sensitive',output.getvalue())

    def test_actual_inventory_rejects_extra_or_missing_files_before_loading(self):
        b=self.bootstrap(); expected=json.loads(self.contents['dependencies.json'])
        rows={b.ROOT:[]}
        for name in self.expected:
            path=b.ROOT/name
            for parent in path.parents:
                if parent==b.ROOT.parent: break
                rows.setdefault(parent,[])
            rows[path.parent].append(path.name)
        walking=[(str(parent),[child.name for child in rows if child.parent==parent and child!=parent],files)
                 for parent,files in rows.items()]
        with patch.object(b,'directory'),patch.object(b.os,'walk',return_value=walking):
            b.inventory(expected)
            bad=copy.deepcopy(walking); bad[0][2].append('unexpected.txt')
            with patch.object(b.os,'walk',return_value=bad),self.assertRaises(ValueError): b.inventory(expected)
            missing=copy.deepcopy(walking); missing[0][2].remove('bootstrap.py')
            with patch.object(b.os,'walk',return_value=missing),self.assertRaises(ValueError): b.inventory(expected)


if __name__=='__main__': unittest.main()
