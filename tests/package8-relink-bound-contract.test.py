"""Exact frozen fourth target and retain-before-validation, synthetic IO only."""
import copy
import importlib.util
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
m=load('bound_relink','tools/package8-relink-bound-contract.py')
fixtures=load('bound_relink_fixtures','tests/package8-relink-disabled-contract.test.py')

class Bound(unittest.TestCase):
    def setUp(self):
        self.h=fixtures.Relink('test_exact_fourth_request_and_six_other_function_preservation')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.p=self.h.prepare(); self.base=m.baseline()
        fake=types.SimpleNamespace(integration=lambda b:self.h.i,postcheck=fixtures.m.postcheck,
            sequence=fixtures.m.sequence,baseline=fixtures.m.baseline)
        for name,value in (('baseline',lambda:fake),('BINDING',self.h.bound),
            ('TARGET_PIN',self.p['request']['beforeSelectedSha256']),
            ('BODY_PIN',self.h.i.flow.plan.digest(self.p['request']['body'])),
            ('PROTECTED_PIN',self.h.i.flow.plan.digest(self.p['protected']))):
            p=patch.object(m,name,value); p.start(); self.addCleanup(p.stop)
        self.i=m.integration()

    def test_exact_before_body_projection_pins_and_no_authority_promotion(self):
        p=self.i.prepare(self.h.before,self.h.snapshot,self.h.payload,self.h.metadata)
        self.assertEqual(p,self.p); self.assertFalse(p['buildAuthorized'])
        for key in ('TARGET_PIN','BODY_PIN','PROTECTED_PIN'):
            with patch.object(m,key,'0'*64):
                with self.assertRaises(ValueError): self.i.prepare(self.h.before,self.h.snapshot,self.h.payload,self.h.metadata)

    def test_actual_runtime_target_and_successful_original_provider_checks(self):
        flow,adapter=m.runtime()
        self.assertEqual(flow.integration.NEXT,m.NEXT); self.assertEqual(adapter.EVIDENCE,m.REMOTE)
        self.assertEqual(adapter.MAX_COMMANDS,32); self.assertEqual(adapter.MAX_HTTP,56)
        a=self.h.args(); a['prepared']=self.p
        self.assertEqual(m.postcheck(self.i).verify(**a)['status'],'LOCAL_NEXT_TARGET_PROVIDER_LINKS_MATCH')
        self.assertNotEqual(flow.integration.identity().rsplit('/',1)[-1],'revokeEmployeeLinkV1')

    def test_retain_each_raw_reply_before_return_and_complete_before_postcheck(self):
        events=[]; value={'unchanged':{'value':'private'}}
        class Original:
            def __init__(self): self.cli=0; self.http=0
            def _read(self,args,fields=None): self.cli+=1; events.append('read'); return value
            def _exchange(self,label,body=None): self.http+=1; events.append('get'); return value
            def collect(self,op):
                self._exchange('run'); events.append('collect'); return value
            def utc(self): return '2026-10-22T00:00:00Z'
        class Memory(m.retained_adapter(Original)):
            def retain(self,name,v): events.append((name,copy.deepcopy(v)))
        obj=Memory()
        self.assertIs(obj._read(['fixed']),value)
        self.assertEqual(events[:2],['read',('cli-001.json',value)])
        self.assertIs(obj.collect({'name':'exact-operation'}),value)
        self.assertEqual(events[2:5],['get',('http-001.json',value),'collect'])
        self.assertEqual(events[-1][0],'readback-observations.json')
        self.assertTrue(events[-1][1]['capturedBeforePostcheck'])
        self.assertEqual(events[-1][1]['completedOperation'],{'name':'exact-operation'})

    def test_retention_failure_is_terminal_no_extra_dispatch_or_replay(self):
        events=[]
        class Original:
            def __init__(self): self.http=0
            def _exchange(self,label,body=None): self.http+=1; events.append(label); return {'value':'private'}
        class Broken(m.retained_adapter(Original)):
            def retain(self,name,value): raise FileExistsError('existing evidence')
        obj=Broken()
        with self.assertRaises(FileExistsError): obj._exchange('run')
        self.assertEqual(events,['run']); self.assertEqual(obj.http,1)

    def test_exact_real_saved_pins_and_historical_sources_unchanged(self):
        import hashlib,json
        d=json.loads((ROOT/'PAL_CONTROL/PACKAGE_8_RELINK_SAVED_BINDING_RESULT_2026_10_22.json').read_bytes())['verifiedSavedHashes']
        text=(ROOT/'tools/package8-relink-bound-contract.py').read_text()
        for key in ('revokeSelectedSha256','readbackResultSha256','relinkBeforeSelectedSha256','relinkBodySha256','relinkProtectedSha256'):
            self.assertIn(d[key],text)
        self.assertEqual(hashlib.sha256((ROOT/'tools/package8-next-disabled-cloud-adapter.py').read_bytes()).hexdigest(),
            'b70ee1e5c46372181c3943fbbf3dd98b67b3472a435679a13aca191e58836f04')
        self.assertNotIn('EXISTING_SERVICE',text)

    def test_private_create_only_retention_scope_flags_and_no_overwrite(self):
        import io,os
        dirs=[]; calls=[]
        class Sink(io.BytesIO):
            def fileno(self): return 41
            def close(self): pass
        sink=Sink()
        obj=m.retained_adapter(object)()
        obj.base=types.SimpleNamespace(directory=lambda p:dirs.append(p))
        obj.p=types.SimpleNamespace(canonical=self.h.i.flow.plan.canonical)
        def opening(path,flags,mode): calls.append((path,flags,mode)); return 41
        nofollow=getattr(os,'O_NOFOLLOW',0x01000000)
        with patch.object(m.os,'O_NOFOLLOW',nofollow,create=True),patch.object(m.os,'open',side_effect=opening),patch.object(m.os,'fdopen',return_value=sink),patch.object(m.os,'fsync'):
            obj.retain('http-001.json',{'raw':'unchanged'})
        self.assertEqual(dirs,[m.REMOTE.parent,m.REMOTE])
        self.assertEqual(calls,[(m.REMOTE/'http-001.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|nofollow,0o600)])
        self.assertEqual(sink.getvalue(),b'{"raw":"unchanged"}\n')
        for bad in ('../prior.json','http-057.json','cli-033.json','token.json'):
            with self.assertRaises(ValueError): obj.retain(bad,{})

if __name__=='__main__': unittest.main()
