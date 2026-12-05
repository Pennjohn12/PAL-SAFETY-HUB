import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    value=importlib.util.module_from_spec(spec); spec.loader.exec_module(value); return value
m=load('preservation_reader','tools/package8-next-preservation-read.py')
fixtures=load('preservation_reader_fixtures','tests/package8-next-preservation-closure.test.py')

class ReaderTests(unittest.TestCase):
    def setUp(self):
        case=fixtures.ClosureTests('test_actual_existing_preservation_and_limited_credit_without_input_changes')
        case.setUp(); self.addCleanup(case.doCleanups)
        self.args=case.args; self.i=case.i; self.contract=fixtures.m
        self.commands=[]; self.requests=[]; self.files={}; self.response_reads=0
        self.bad_account=False; self.status=200; self.oversize=False; self.drift=None
        self.session_raw=(ROOT/'tools/package8-next-postcheck-diagnostic.py').read_bytes()
        self.snapshot_raw=(ROOT/'tools/package8-next-disabled-cloud-adapter.py').read_bytes()
        self.session=m.method(self.session_raw,(14345,'d7e8bd20b38e27e036d38541d40a791c01cfb8e6b4e5230c9180d0b39602e7f5'),'ReadOnly','session')
        self.snapshot=m.method(self.snapshot_raw,(13533,'b70ee1e5c46372181c3943fbbf3dd98b67b3472a435679a13aca191e58836f04'),'Adapter','snapshot')
        self.backend=types.SimpleNamespace(command=self.command)
        self.reader=m.Collector(self.i,self.backend,self.session,self.snapshot)
        owner=self
        class Connection:
            def __init__(self,host,**kwargs):
                owner.assertEqual(kwargs['timeout'],30); self.host=host
            def request(self,method,path,headers):
                owner.assertEqual(method,'GET'); owner.assertIn('Authorization',headers)
                owner.requests.append((self.host,path,method))
                label=('TARGET_BEFORE','uploadIam','managedIam','SOURCE','RUN','POLICY','TARGET_AFTER')[len(owner.requests)-1]
                owner.assertEqual((self.host,path),owner.reader.routes[label])
                mapping={'TARGET_BEFORE':owner.args['target_before'],'TARGET_AFTER':owner.args['target_after'],
                    'uploadIam':owner.args['snapshot']['uploadPolicy'],'managedIam':owner.args['snapshot']['managedPolicy'],
                    'SOURCE':owner.args['source_metadata'],'RUN':owner.args['run'],'POLICY':owner.args['policy']}
                self.value=copy.deepcopy(mapping[label])
                if owner.drift==label: self.value['drift']=True
            def getresponse(self): self.status=owner.status; return self
            def getheader(self,name,default): return default
            def read(self,cap):
                owner.response_reads+=1
                return b'x'*(m.CAP+1) if owner.oversize else m.canonical(self.value)
            def close(self): pass
        def save(name,value):
            if name in self.files: raise FileExistsError('private path')
            self.files[name]=copy.deepcopy(value)
        for p in (patch.object(m.http.client,'HTTPSConnection',Connection),patch.object(m,'save',side_effect=save)):
            p.start(); self.addCleanup(p.stop)

    def command(self,args,cap):
        self.commands.append(args); words=args[1:]; s=self.args['snapshot']
        self.assertEqual(args[0],m.GCLOUD); self.assertLessEqual(cap,m.CAP)
        if words[:2]==['auth','list']: return b'wrong\n' if self.bad_account else (m.ACCOUNT+'\n').encode()
        if words[:2]==['auth','print-access-token']: return b'M'*32+b'\n'
        if words[:2]==['config','list']: value={'core':{'project':m.PROJECT,'account':m.ACCOUNT}}
        elif words[:2]==['projects','describe']: value={'projectId':m.PROJECT,'projectNumber':'353920863212','lifecycleState':'ACTIVE'}
        elif words[:2]==['projects','get-iam-policy']: value=s['projectPolicy']
        elif words[:3]==['artifacts','repositories','get-iam-policy']: value=s['repositoryPolicy']
        elif words[:3]==['artifacts','repositories','describe']: value=s['repository']
        elif words[:2]==['iam','service-accounts']:
            kind='builder' if any(self.i.flow.grants.BUILDER in x for x in words) else 'runtime'
            key=kind+'Keys' if words[2:4]==['keys','list'] else kind+'Policy' if words[2]=='get-iam-policy' else kind
            value=s[key]
        elif words[:2]==['functions','list']: value=s['FUNCTIONS_INVENTORY']
        elif words[:3]==['run','services','list']: value=s['RUN_CENTRAL' if '--region=us-central1' in words else 'RUN_EAST']
        elif words[:3]==['storage','buckets','describe']:
            kind='upload' if words[3]=='gs://'+self.i.flow.grants.TARGETS['upload'][0] else 'managed'
            value=s[kind+'Bucket']
        else: self.fail('unexpected command')
        return m.canonical(value)

    def run_collect(self):
        a=self.args
        return m.collect(self.reader,self.contract,a['prepared'],a['observation_raw'],a['recheck_result'],a['payload'])

    def test_complete_actual_pinned_methods_and_closure_exact_bounds(self):
        result=self.run_collect()
        self.assertEqual(result['status'],'LOCAL_SELECTED_PRESERVATION_CLOSURE_MATCH')
        self.assertFalse(result['releaseReady'])
        self.assertEqual((len(self.commands),len(self.requests),self.reader.cli,self.reader.dispatched,self.reader.http),(18,7,18,18,7))
        self.assertEqual(len(self.files),21)
        with self.assertRaises(ValueError): self.reader._exchange('TARGET_BEFORE')
        with self.assertRaises(ValueError): self.reader.dispatch([m.GCLOUD,'builds','submit'],m.CAP)
        self.assertEqual((len(self.commands),len(self.requests)),(18,7))

    def test_wrong_account_and_early_target_drift_stop_without_followups(self):
        self.bad_account=True
        with self.assertRaises(ValueError): self.run_collect()
        self.assertEqual((len(self.commands),len(self.requests)),(1,0))
        self.bad_account=False; self.commands.clear(); self.reader=m.Collector(self.i,self.backend,self.session,self.snapshot)
        self.drift='TARGET_BEFORE'
        with self.assertRaises(ValueError): self.run_collect()
        self.assertEqual((len(self.commands),len(self.requests)),(4,1))

    def test_protocol_errors_have_no_error_body_and_no_retry(self):
        self.status=302
        with self.assertRaises(ValueError): self.run_collect()
        self.assertEqual((len(self.commands),len(self.requests),self.response_reads),(4,1,0))

    def test_oversized_response_fails_and_metadata_or_authority_drift_denies(self):
        self.oversize=True
        with self.assertRaises(ValueError): self.run_collect()
        self.assertEqual(len(self.requests),1)
        self.oversize=False; self.commands.clear(); self.requests.clear(); self.files.clear()
        self.reader=m.Collector(self.i,self.backend,self.session,self.snapshot); self.drift='RUN'
        with self.assertRaises(ValueError): self.run_collect()
        self.assertEqual((len(self.commands),len(self.requests)),(18,7))

    def test_method_pins_and_default_main_full_orchestration_clear_token(self):
        with self.assertRaises(ValueError): m.method(self.session_raw+b'\n',(14345,'d7e8bd20b38e27e036d38541d40a791c01cfb8e6b4e5230c9180d0b39602e7f5'),'ReadOnly','session')
        manifest=(ROOT/'output/package8-next-disabled-capsule-5e40012-v2/dependencies.json').read_bytes()
        assets={str(m.CAPSULE/name):(ROOT/name).read_bytes() for name in json.loads(manifest)}
        assets[str(m.CAPSULE/'dependencies.json')]=manifest
        runner=(ROOT/'tools/package8-next-preservation-read.py').read_bytes()
        assets[str(m.ROOT/'runner.py')]=runner
        assets[str(m.ROOT/'closure.py')]=(ROOT/'tools/package8-next-preservation-closure.py').read_bytes()
        assets[str(m.DIAG/'diagnostic.py')]=self.session_raw
        assets[str(m.RECHECK/'recheck.py')]=(ROOT/'tools/package8-next-results-recheck.py').read_bytes()
        assets[str(m.DIAG/'observations.json')]=self.args['observation_raw']
        assets[str(m.RECHECK/'result.json')]=m.canonical(self.args['recheck_result'])
        assets[str(m.PARENT/'readonly-managed-source-bytes-6dcf5a2-source.zip')]=self.args['payload']
        receipt=json.loads((ROOT/'PAL_CONTROL/PACKAGE_8_MANAGED_SOURCE_BYTES_RESULT_2026_10_21.json').read_text())['record']
        assets[str(m.PARENT/'readonly-managed-source-bytes-6dcf5a2-result.json')]=m.canonical(receipt)+b'\n'
        old_inputs={'preflight.json':self.args['prepared'],'patch-attempt.json':{},'failure.json':{},'operation-000.json':{}}
        pins={}
        for name,value in old_inputs.items():
            raw=m.canonical(value); assets[str(m.CAPSULE/name)]=raw; pins[name]=[len(raw),hashlib.sha256(raw).hexdigest()]
        assets[str(m.DIAG/'input-pins.json')]=m.canonical(pins)
        def read(path,pin=None,cap=m.CAP):
            raw=assets[str(path)]; self.assertLessEqual(len(raw),cap)
            if pin is not None: self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),tuple(pin))
            return raw
        original=m.definitions
        def definitions(raw,name,path):
            if name=='closure_integration': return self.i
            if name=='bounded_read_transport': return self.backend
            return original(raw,name,path)
        original_collector=m.Collector
        def collector(*args): self.reader=original_collector(*args); return self.reader
        out=io.StringIO()
        with patch.object(m,'read',side_effect=read),patch.object(m,'directory'), \
             patch.object(m,'__file__',str(m.ROOT/'runner.py')), \
             patch.object(m.sys,'argv',['runner.py','--sha256',hashlib.sha256(runner).hexdigest()]), \
             patch.object(m.Path,'lstat',return_value=types.SimpleNamespace(st_size=len(runner))), \
             patch.object(m.Path,'iterdir',return_value=iter([m.ROOT/'runner.py',m.ROOT/'closure.py'])), \
             patch.object(m,'definitions',side_effect=definitions),patch.object(m,'Collector',side_effect=collector), \
             patch.object(m.sys,'stdout',out):
            result=m.main()
        self.assertEqual(result,0,out.getvalue()); self.assertIn('PRESERVATION_MATCH_PENDING_REVIEW',out.getvalue())
        self.assertIsNone(self.reader.token); self.assertFalse(self.files['result.json']['releaseReady'])
        self.assertEqual((len(self.commands),len(self.requests)),(18,7))

if __name__=='__main__': unittest.main()
