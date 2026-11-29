"""Actual adapter/sequence/private checks with fake CLI/TLS/private storage."""
import contextlib
import copy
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
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

a=load('cloud_adapter','tools/package8-next-disabled-cloud-adapter.py')
f=load('flow_cases','tests/package8-next-disabled-flow.test.py')
upload=load('strict_parser','tools/package8-sdk14-source-upload.py')


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.h=f.FlowTests('test_complete_actual_flow_with_one_patch_bound_readback_and_final_preservation')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.flow=f.m; self.args=self.h.harness.args
        self.memory=f.MemoryIO(self.h.harness)
        self.commands=[]; self.requests=[]; self.files={}; self.opens=[]; self.directories=[]
        self.fail_status=None; self.oversize=False; self.ambiguous_patch=False; self.closed=0; self.reads=0
        self.clock=0; self.never_done=False
        base=types.SimpleNamespace(directory=lambda p:self.directories.append(p),read_pinned=self.read_archive)
        transport=types.SimpleNamespace(command=self.command)
        decision={'function':self.flow.integration.identity(),'sourceReuseApproved':True,'oneDisabledUpdateApproved':True,
                  'costStopReviewed':True,'utcDate':'2026-10-19','automaticRetry':False}
        self.adapter=a.Adapter(base,self.flow,upload,transport,decision)
        self.adapter.started=0; self.adapter.monotonic=lambda:self.clock
        self.adapter.utc=lambda:self.args['completed'] if self.adapter.patch_sent else self.args['started']
        self.adapter.sleep=lambda seconds:self.tick(seconds)
        owner=self
        class Sink:
            def __init__(self,path): self.path=path
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def write(self,raw): owner.files[self.path.name]=raw; return len(raw)
            def flush(self): pass
            def fileno(self): return 123
        class Connection:
            def __init__(self,host,**kwargs):
                owner.assertEqual(kwargs['timeout'],30); self.host=host
            def request(self,method,path,body,headers):
                owner.assertEqual(headers,{'Authorization':'Bearer '+'X'*32,'Content-Type':'application/json','Accept-Encoding':'identity'})
                owner.requests.append((self.host,path,method,body))
                if owner.ambiguous_patch and method=='PATCH': raise TimeoutError('sensitive backend token/path')
                self.value=owner.response(self.host,path,method,body)
            def getresponse(self): self.status=owner.fail_status or 200; return self
            def getheader(self,name,default): return default
            def read(self,cap):
                owner.assertEqual(self.status,200); owner.reads+=1; owner.assertEqual(cap,a.CAP+1)
                return b'x'*(a.CAP+1) if owner.oversize else json.dumps(self.value).encode()
            def close(self): owner.closed+=1
        def create(path,flags,mode):
            self.assertEqual(path.parent,a.EVIDENCE); self.assertEqual(mode,0o600)
            self.assertTrue(flags & a.os.O_EXCL); self.assertTrue(flags & a.os.O_CREAT)
            if path.name in self.files: raise FileExistsError('sensitive exists')
            self.opens.append(path); return path
        for patcher in (patch.object(a.http.client,'HTTPSConnection',Connection),
                        patch.object(a.os,'O_NOFOLLOW',0,create=True),patch.object(a.os,'open',side_effect=create),
                        patch.object(a.os,'fdopen',side_effect=lambda fd,*args:Sink(fd)),patch.object(a.os,'fsync')):
            patcher.start(); self.addCleanup(patcher.stop)

    def tick(self,seconds): self.assertEqual(seconds,15); self.clock+=seconds
    def read_archive(self,path,size,sha):
        self.assertEqual((path,size,sha),(a.ARCHIVE,*a.ARCHIVE_PIN)); return self.args['payload']

    def command(self,args,cap):
        self.commands.append(args); self.assertEqual(args[0],a.GCLOUD)
        self.assertIn('--project='+a.PROJECT,args); self.assertLessEqual(cap,a.CAP)
        words=args[1:]; s=self.memory.before_snapshot if self.adapter.snapshots<2 else self.memory.final_snapshot
        if words[:2]==['auth','list']: return (a.ACCOUNT+'\n').encode()
        self.assertIn('--account='+a.ACCOUNT,args)
        if words[:2]==['auth','print-access-token']: return b'X'*32+b'\n'
        if words[:2]==['config','list']: value={'core':{'project':a.PROJECT,'account':a.ACCOUNT}}
        elif words[:2]==['projects','describe']: value={'projectId':a.PROJECT,'projectNumber':'353920863212','lifecycleState':'ACTIVE'}
        elif words[:2]==['projects','get-iam-policy']: value=s['projectPolicy']
        elif words[:3]==['artifacts','repositories','get-iam-policy']: value=s['repositoryPolicy']
        elif words[:3]==['artifacts','repositories','describe']: value=s['repository']
        elif words[:2]==['iam','service-accounts']:
            kind='builder' if any(self.flow.integration.flow.grants.BUILDER in x for x in words) else 'runtime'
            key=kind+'Keys' if words[2:4]==['keys','list'] else kind+'Policy' if words[2]=='get-iam-policy' else kind
            value=s[key]
        elif words[:3]==['storage','buckets','describe']:
            kind='upload' if words[3]=='gs://'+self.flow.integration.flow.grants.TARGETS['upload'][0] else 'managed'
            value=s[kind+'Bucket']
        elif words[:2]==['functions','list']: value=s['FUNCTIONS_INVENTORY']
        elif words[:3]==['run','services','list']: value=s['RUN_CENTRAL' if '--region=us-central1' in words else 'RUN_EAST']
        else: raise AssertionError('Unexpected CLI verb')
        return json.dumps(value).encode()

    def response(self,host,path,method,body):
        i=self.flow.integration
        if method=='PATCH':
            self.assertEqual((host,path),self.adapter._route('patch'))
            self.assertEqual(json.loads(body),self.args['prepared']['request']['body'])
            op=copy.deepcopy(self.args['completed_operation']); op['done']=False; op.pop('response'); return op
        self.assertEqual(method,'GET'); self.assertIsNone(body)
        if host=='cloudfunctions.googleapis.com':
            if path=='/v2/'+i.identity():
                return self.args['after'] if self.adapter.patch_sent else self.args['prepared']['request']['before']
            self.assertEqual(path,'/v2/'+self.args['completed_operation']['name'])
            op=copy.deepcopy(self.args['completed_operation'])
            if self.never_done: op['done']=False; op.pop('response')
            return op
        if host=='run.googleapis.com':
            if path=='/v2/'+self.args['run']['name']: return self.args['run']
            if path=='/v2/'+self.args['run']['name']+':getIamPolicy?options.requestedPolicyVersion=3': return self.args['policy']
            self.assertEqual(path,'/v2/'+self.args['revision']['name']); return self.args['revision']
        if host=='cloudbuild.googleapis.com':
            self.assertEqual(path,'/v1/'+self.args['build']['name']); return self.args['build']
        self.assertEqual(host,'storage.googleapis.com')
        if '/iam?' in path:
            key='upload' if i.flow.grants.TARGETS['upload'][0] in path else 'managed'
            return self.memory.before_snapshot[key+'Policy']
        if path==self.adapter._route('source')[1]: return self.args['source_metadata']
        self.assertIn('approveEmployeeLinkV1%2Ffunction-source.zip?generation=',path)
        return self.args['managed_metadata']

    def run_flow(self):
        output=io.StringIO()
        with contextlib.redirect_stdout(output):
            try: result=self.flow.Once().run(self.adapter,self.args['payload'],self.args['source_byte_receipt'])
            finally: self.adapter.clear_token()
        self.assertEqual(output.getvalue(),''); self.assertIsNone(self.adapter.token)
        return result

    def test_actual_adapter_sequence_postcheck_and_persistence_pass_with_exact_counts(self):
        result=self.run_flow()
        self.assertEqual(result['status'],'LOCAL_NEXT_DISABLED_FLOW_MATCH',result)
        self.assertEqual((self.adapter.cli,self.adapter.http,self.adapter.patch_attempts),(32,17,1))
        self.assertEqual(sum(r[2]=='PATCH' for r in self.requests),1)
        self.assertIn('receipt.json',self.files); self.assertIn('attempt.claim',self.files)
        self.assertEqual(self.closed,len(self.requests))
        self.assertTrue(all(r[0] in ('cloudfunctions.googleapis.com','run.googleapis.com','cloudbuild.googleapis.com','storage.googleapis.com') for r in self.requests))
        self.assertNotIn('Bearer',json.dumps(result)); self.assertFalse(result['releaseReady'])

    def test_approval_or_stale_cost_day_denies_before_credentials(self):
        for key,value in (('sourceReuseApproved',False),('oneDisabledUpdateApproved',False),
                          ('costStopReviewed',False),('automaticRetry',True),('utcDate','2026-10-18')):
            original=copy.deepcopy(self.adapter.decision); self.adapter.decision[key]=value
            with self.assertRaises(ValueError): self.adapter.claim({'function':self.flow.integration.identity(),'attemptConsumed':True})
            self.assertEqual(self.commands,[]); self.assertEqual(self.requests,[]); self.assertEqual(self.opens,[])
            self.adapter.decision=original

    def test_numeric_boolean_lookalikes_and_nonexact_decisions_deny_before_any_io(self):
        for key,value in (('sourceReuseApproved',1),('oneDisabledUpdateApproved',1),
                          ('costStopReviewed',1),('automaticRetry',0),('utcDate',None),('extra',True)):
            original=copy.deepcopy(self.adapter.decision); self.adapter.decision[key]=value
            with self.assertRaises(ValueError): self.adapter.claim({'function':self.flow.integration.identity(),'attemptConsumed':True})
            self.assertEqual(self.commands,[]); self.assertEqual(self.requests,[]); self.assertEqual(self.opens,[])
            self.adapter.decision=original
        with self.assertRaises(ValueError): self.adapter.claim({'function':self.flow.integration.identity(),'attemptConsumed':1})
        self.assertEqual(self.commands,[]); self.assertEqual(self.opens,[])

    def test_no_unknown_commands_routes_mutation_before_attempt_or_second_patch(self):
        with self.assertRaises(ValueError): self.adapter._command(['config','list'])
        self.adapter.claim({'function':self.flow.integration.identity(),'attemptConsumed':True})
        for label in ('unknown','patch'):
            with self.assertRaises(ValueError): self.adapter._exchange(label,b'{}' if label=='patch' else None)
        with self.assertRaises(ValueError): self.adapter._command(['iam','service-accounts','add-iam-policy-binding'])
        self.assertEqual(self.requests,[])

    def test_http_failure_never_reads_error_body_retries_or_patches(self):
        self.fail_status=403; result=self.run_flow()
        self.assertEqual(result['status'],'STOP'); self.assertEqual(self.reads,0)
        self.assertEqual(len(self.requests),1); self.assertEqual(self.adapter.patch_attempts,0)
        self.assertNotIn('receipt.json',self.files)

    def test_response_cap_closes_connection_and_prevents_patch(self):
        self.oversize=True; result=self.run_flow()
        self.assertEqual(result['status'],'STOP'); self.assertEqual(len(self.requests),1)
        self.assertEqual(self.closed,1); self.assertEqual(self.adapter.patch_attempts,0)

    def test_ambiguous_patch_is_consumed_and_never_resubmitted(self):
        self.ambiguous_patch=True; result=self.run_flow()
        self.assertEqual(result['status'],'STOP'); self.assertEqual(result['patchAttempts'],1)
        count=len(self.requests)
        with self.assertRaises(ValueError): self.adapter._exchange('patch',b'{}')
        with self.assertRaises(ValueError): self.adapter.patch(self.args['prepared']['request']['body'],self.args['prepared']['request']['mask'])
        self.assertEqual(len(self.requests),count); self.assertTrue(result['cloudMayStillBeRunning'])

    def test_claim_collision_blocks_another_adapter_attempt(self):
        self.adapter.claim({'function':self.flow.integration.identity(),'attemptConsumed':True}); count=len(self.commands)
        self.adapter.claimed=False
        with self.assertRaises(FileExistsError): self.adapter.claim({'function':self.flow.integration.identity(),'attemptConsumed':True})
        self.assertEqual(len(self.commands),count)

    def test_snapshot_order_and_source_ready_path_limits(self):
        for method in (self.adapter.snapshot,self.adapter.source_metadata,self.adapter.collect):
            with self.assertRaises((ValueError,TypeError)): method()
        self.assertEqual(self.requests,[])
        self.assertEqual((a.MAX_COMMANDS,a.MAX_HTTP),(32,56))
        self.assertFalse(hasattr(a,'main'))

    def test_exact_pinned_numeric_project_revision_is_preserved_not_rewritten(self):
        prior=self.args['revision']['name']
        numeric=prior.replace('projects/pal-safety-hub-staging/','projects/353920863212/')
        self.args['revision']['name']=numeric
        self.args['run']['latestReadyRevision']=numeric
        result=self.run_flow()
        self.assertEqual(result['status'],'LOCAL_NEXT_DISABLED_FLOW_MATCH',result)
        self.assertIn(('run.googleapis.com','/v2/'+numeric,'GET',None),self.requests)
        self.assertEqual(self.args['revision']['name'],numeric)

    def test_foreign_project_ready_revision_stops_before_nested_get(self):
        self.args['run']['latestReadyRevision']=self.args['run']['latestReadyRevision'].replace(
            'projects/pal-safety-hub-staging/','projects/999999999999/')
        result=self.run_flow()
        self.assertEqual(result['phase'],'READBACK')
        self.assertFalse(any('999999999999' in r[1] for r in self.requests))


if __name__=='__main__': unittest.main()
