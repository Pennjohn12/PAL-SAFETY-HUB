"""Unwired one-target sequence. No default/cloud transport or approval.

Adapter obligations: exact bounded credential/command/HTTP allowlists, private
create-only durable claim/evidence, authenticated unmodified observations and
cost/authority preflights. No adapter is supplied or authorized by this module.
"""
import copy
import hashlib
from pathlib import Path
import types


def pinned(name,sha):
    path=Path(__file__).with_name(name); raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=sha: raise ValueError('NEXT_FLOW_PIN')
    value=types.ModuleType(name); value.__file__=str(path)
    exec(compile(raw,str(path),'exec'),value.__dict__); return value


integration=pinned('package8-next-disabled-integration.py','4781dab9f49511d8162e45e3d5c93ff624db4ba5fb4e4c06180995dbd10dd380')
postcheck=pinned('package8-next-disabled-postcheck.py','357eb6210e428e8bc85bc7ea2da03d2a60d2200f2810fe91f3cb2bba3023561f')
MAX_POLLS=40
POLL_SECONDS=15
OPERATION_SECONDS=1200
TOTAL_SECONDS=2400


def require(ok):
    if not ok: raise ValueError('NEXT_FLOW_CHECK_FAILED')


class Once:
    def __init__(self): self.used=False

    def run(self,io,payload,source_byte_receipt):
        if self.used:
            return {'status':'STOP','phase':'ALREADY_USED','patchAttempts':0,'retryAllowed':False,'releaseReady':False}
        self.used=True
        phase='CLAIM'; patches=0; polls=0; op_name=None
        def stage(label):
            nonlocal phase
            phase=label; elapsed=io.monotonic()-start
            require(type(elapsed) in (int,float) and 0<=elapsed<TOTAL_SECONDS)
        try:
            start=io.monotonic()
            io.claim({'function':integration.identity(),'attemptConsumed':True})
            stage('PREFLIGHT')
            before=copy.deepcopy(io.target_function())
            snapshot=copy.deepcopy(io.snapshot())
            metadata=copy.deepcopy(io.source_metadata())
            prepared=integration.prepare(before,snapshot,payload,metadata)
            # Validate the bounded completed source-byte record before any PATCH,
            # not only during postchecks. Never promote its authority flags.
            require(type(source_byte_receipt) is dict and integration.flow.plan.digest(source_byte_receipt)
                    =='937a3f6fbf93f9e98c1b35d46d11daa5f0f70031e46e7d69ee27edb4f6d02ac2')
            io.save('preflight.json',prepared)
            stage('FINAL_TARGET_SOURCE')
            integration.verify_before_patch(prepared,io.target_function(),payload,io.source_metadata())
            stage('PATCH')
            started=io.utc(); integration.flow.plan.stamp(started)
            io.save('patch-attempt.json',{'function':integration.identity(),'started':started,
                'bodySha256':integration.flow.plan.digest(prepared['request']['body'])})
            patches=1; operation_start=io.monotonic()
            raw_op=io.patch(copy.deepcopy(prepared['request']['body']),prepared['request']['mask'])
            op=integration.operation(raw_op); op_name=op['name']
            io.save('operation-000.json',op)
            while not op['done']:
                stage('POLL')
                require(polls<MAX_POLLS and 0<=io.monotonic()-operation_start<OPERATION_SECONDS)
                io.sleep(POLL_SECONDS); stage('POLL')
                require(0<=io.monotonic()-operation_start<OPERATION_SECONDS)
                polls+=1; raw_op=io.poll(op_name); op=integration.operation(raw_op,op_name)
                io.save(f'operation-{polls:03d}.json',op)
            stage('OPERATION_RESULT'); require(not op['failed'] and 'build' in op)
            stage('READBACK')
            observations=io.collect(copy.deepcopy(raw_op))
            require(type(observations) is dict and set(observations)=={'after','run','policy','build','managed_metadata','revision'})
            stage('POSTCHECK'); completed=io.utc()
            checked=postcheck.verify(prepared,payload,metadata,source_byte_receipt,raw_op,
                started=started,completed=completed,**observations)
            stage('PRESERVATION')
            preserved=integration.verify_final(prepared,io.snapshot(),observations['after'],payload,io.source_metadata())
            stage('RECEIPT')
            result={'status':'LOCAL_NEXT_DISABLED_FLOW_MATCH','function':integration.identity(),
                'patchAttempts':patches,'polls':polls,'operation':op_name,'checks':checked,'preservation':preserved,
                'retryAllowed':False,'liveEvidenceVerified':False,'sourceReuseAuthorized':False,
                'buildAuthorized':False,'deploymentAuthorized':False,'nextFunctionAuthorized':False,
                'package8Complete':False,'releaseReady':False}
            io.save('receipt.json',result); return result
        except Exception:
            # No arbitrary backend message/error body, tokens, names or data.
            result={'status':'STOP','phase':phase,'patchAttempts':patches,'polls':polls,
                'operation':op_name,'reason':'NEXT_FLOW_CHECK_FAILED','retryAllowed':False,
                'cloudMayStillBeRunning':patches==1,'liveEvidenceVerified':False,'releaseReady':False}
            try: io.save('failure.json',result)
            except Exception: result['failureEvidenceSaved']=False
            else: result['failureEvidenceSaved']=True
            return result
