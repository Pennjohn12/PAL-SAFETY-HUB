"""Exact fourth-target saved binding and lossless private evidence adapter.

Definitions only. A later approved capsule still requires fresh preflights,
one action-time/cost decision and existing credentials; no default executor.
"""
import hashlib
import os
from pathlib import Path
import types

NEXT='relinkEmployeeIdentityV1'
REMOTE=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902/next-disabled-relink-ee38438')
BINDING={'schema':'P8_COMPLETED_REVOKE_READBACK_V1','target':'revokeEmployeeLinkV1',
    'selectedSha256':'3f4a78d00da280e1ed109a2aeaf89f064775b0b5b27f1fdfaa5a189eedbe8aed',
    'readbackResultSha256':'fc3993dcd7ba185d75832b1bbdb9ba3195d7868591041ebf292ec8d7bf398197'}
TARGET_PIN='a8e12b73405a239eaf191c5ed1bd55fbd8af806dcac97653af0cc5db4894d849'
BODY_PIN='32e39c507d18e2fb82b9fd07600464670c2b1b4acaf1f897aebf10dfd247bae7'
PROTECTED_PIN='3dd2c63af2ca15d545d69109dd6bb0068feeb6dbafb54fa85d9020585318e127'

def require(ok,reason):
    if not ok: raise ValueError(reason)

def baseline():
    path=Path(__file__).with_name('package8-relink-disabled-contract.py'); raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()=='9211c8b41abd9b0280f1ec7aa5183a9e239f181d76fb450183ef6f2a37d3452a','RELINK_BOUND_DEPENDENCY')
    m=types.ModuleType('pinned_unwired_relink'); m.__file__=str(path)
    exec(compile(raw,str(path),'exec'),m.__dict__); return m

def integration():
    old=baseline().integration(dict(BINDING))
    plan=types.ModuleType('bound_relink_plan'); plan.__dict__.update(old.plan.__dict__)
    original_request=old.plan.prepare_request
    def request(target,before,payload,source_metadata):
        require(target==NEXT,'RELINK_BOUND_TARGET')
        value=original_request(target,before,payload,source_metadata)
        require(value['beforeSelectedSha256']==TARGET_PIN,'RELINK_BOUND_BEFORE')
        require(old.flow.plan.digest(value['body'])==BODY_PIN,'RELINK_BOUND_BODY')
        return value
    plan.prepare_request=request
    original=old.plan.verify_repeated_observation
    plan.verify_repeated_observation=types.FunctionType(original.__code__,plan.__dict__,original.__name__,original.__defaults__)
    result=types.ModuleType('bound_relink_integration'); result.__dict__.update(old.__dict__); result.plan=plan
    for name in ('authority_projection','prepare','verify_before_patch','verify_final','operation','readback_paths'):
        f=getattr(old,name)
        result.__dict__[name]=types.FunctionType(f.__code__,result.__dict__,name,f.__defaults__,f.__closure__)
    def projection(snapshot,after=False):
        value=old.projection(snapshot,after)
        require(old.flow.plan.digest(value)==PROTECTED_PIN,'RELINK_BOUND_PROTECTED')
        return value
    result.projection=projection
    return result

def postcheck(contract): return baseline().postcheck(contract)
def sequence(contract): return baseline().sequence(contract)

def retained_adapter(original):
    class Retained(original):
        def retain(self,name,value):
            allowed={'readback-observations.json'}|{f'http-{n:03}.json' for n in range(1,57)}|{f'cli-{n:03}.json' for n in range(1,33)}
            require(name in allowed,'RELINK_RETAIN_SCOPE')
            self.base.directory(REMOTE.parent); self.base.directory(REMOTE)
            raw=self.p.canonical(value)+b'\n'
            require(len(raw)<=12*2097152,'RELINK_RETAIN_CAP')
            fd=os.open(REMOTE/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as f:
                require(f.write(raw)==len(raw),'RELINK_RETAIN_WRITE'); f.flush(); os.fsync(f.fileno())

        def _read(self,args,fields=None):
            value=super()._read(args,fields)
            require(type(self.cli) is int and 1<=self.cli<=32,'RELINK_RETAIN_CLI')
            self.retain(f'cli-{self.cli:03}.json',value)
            return value

        def _exchange(self,label,body=None):
            value=super()._exchange(label,body)
            require(type(self.http) is int and 1<=self.http<=56,'RELINK_RETAIN_HTTP')
            self.retain(f'http-{self.http:03}.json',value)
            return value

        def collect(self,completed_operation):
            value=super().collect(completed_operation)
            self.retain('readback-observations.json',{'completedOperation':completed_operation,
                'observedAt':self.utc(),'values':value,'capturedBeforePostcheck':True})
            return value
    return Retained

def runtime():
    contract=integration(); base=baseline().baseline()
    flow=types.ModuleType('bound_relink_flow'); flow.integration=contract; flow.Once=sequence(contract)
    old=base.pinned('package8-next-disabled-cloud-adapter.py','b70ee1e5c46372181c3943fbbf3dd98b67b3472a435679a13aca191e58836f04')
    adapter=types.ModuleType('bound_relink_adapter'); adapter.__dict__.update(old.__dict__); adapter.EVIDENCE=REMOTE
    methods={name:types.FunctionType(f.__code__,adapter.__dict__,name,f.__defaults__,f.__closure__)
        for name,f in vars(old.Adapter).items() if type(f) is types.FunctionType}
    adapter.Adapter=retained_adapter(type('RelinkAdapter',(),methods))
    return flow,adapter
