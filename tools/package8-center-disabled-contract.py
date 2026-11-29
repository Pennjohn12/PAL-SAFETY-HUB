"""Sixth disabled-only target; inherited immutable evidence, no default executor."""
import copy
import hashlib
import http.client
from pathlib import Path
import ssl
import types

NEXT='getMyLinkedEmployeeCenterV2'
FIFTH='resumeMyEmployeeLinkOperationV1'
PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
SAVED=PARENT/'next-disabled-resume-9f215b3-r02'
REMOTE=PARENT/'next-disabled-center-9032404'
FIFTH_PIN='ae2914a083e6760a086862828d5e3efe934fd075b783967ecbbb61fd251499e5'
TARGET_PIN='ebec070bb4a5c10c876bea0ce386654c4f8efe7c5e461e852126eae3e8fe50ca'
RECEIPT_SHA='7f8d399b00d0464bbbe37075f8e6a85cc6b7894fed5690eca767c61c851e1ceb'
OBSERVATION_SHA='98a89a3c6d103dc08f50675aa6cac228be3c0e50189e6b0a0951d2dd43615403'
PROTECTED_PIN='bb11a9b8ddbf53bbb8fe47ee6ec2f966d966e40ecc47cedef48e118b15376d83'
CAP=2097152

def require(ok,reason):
    if not ok: raise ValueError(reason)

def pinned(name,sha):
    path=Path(__file__).with_name(name); raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==sha,'CENTER_DEPENDENCY_PIN')
    m=types.ModuleType(name); m.__file__=str(path)
    exec(compile(raw,str(path),'exec'),m.__dict__); return m

def predecessor():
    return pinned('package8-resume-disabled-contract.py','8d8804562a0d9b5f2b16967bca11252e002f6fe3b16117612b79d38204ce2c0b')

def baseline(previous): return previous.predecessor().baseline().baseline()

def prior():
    previous=predecessor()
    # Reuse the reviewed complete saved-loader algorithm, not a reimplemented
    # subset. All fifth/target bindings are fixed independently of file content.
    namespace={**previous.prior.__globals__,'NEXT':NEXT,'SAVED':SAVED,'FOURTH':FIFTH,'FOURTH_PIN':FIFTH_PIN,
        'TARGET_PIN':TARGET_PIN,'RECEIPT_SHA':RECEIPT_SHA,'OBSERVATION_SHA':OBSERVATION_SHA,
        'predecessor':lambda:previous,'pinned':pinned}
    return types.FunctionType(previous.prior.__code__,namespace,'center_saved_prior')()

def integration():
    saved=prior(); previous=predecessor(); previous_integration=previous.integration()
    generic=baseline(previous).integration(); generic.NEXT=NEXT
    generic.COMPLETED_PINS={**previous_integration.COMPLETED_PINS,FIFTH:FIFTH_PIN}
    generic.SAVED_FOURTH=copy.deepcopy(previous_integration.SAVED_FOURTH)
    generic.SAVED_FIFTH=copy.deepcopy(saved)
    plan=types.ModuleType('center_pinned_request_plan'); plan.__dict__.update(generic.plan.__dict__)
    original=generic.plan.prepare_request
    def request(target,before,payload,source_metadata):
        require(target==NEXT,'CENTER_TARGET_ONLY')
        require(all(plan.corrected.init.same(before.get(k),saved['before'].get(k)) for k in plan.corrected.SELECTED),
            'CENTER_REQUEST_INPUT_DRIFT')
        value=original(target,before,payload,source_metadata)
        require(value['beforeSelectedSha256']==TARGET_PIN,'CENTER_TARGET_PIN')
        return value
    plan.prepare_request=request
    f=generic.plan.verify_repeated_observation
    plan.verify_repeated_observation=types.FunctionType(f.__code__,plan.__dict__,f.__name__,f.__defaults__)
    result=types.ModuleType('center_disabled_integration'); result.__dict__.update(generic.__dict__); result.plan=plan
    for name in ('authority_projection','prepare','verify_before_patch','verify_final','operation','readback_paths'):
        f=getattr(generic,name)
        result.__dict__[name]=types.FunctionType(f.__code__,result.__dict__,name,f.__defaults__,f.__closure__)
    def projection(snapshot,after=False):
        if not after:
            preserved=previous_integration.projection(snapshot,after=True)
            require(generic.flow.plan.digest(preserved)==PROTECTED_PIN,'CENTER_PRIOR_PROTECTED_DRIFT')
        return generic.projection(snapshot,after)
    result.projection=projection
    return result

def postcheck(contract):
    require(contract.NEXT==NEXT,'CENTER_TARGET_ONLY')
    original=baseline(predecessor()).postcheck
    return types.FunctionType(original.__code__,{**original.__globals__,'NEXT':NEXT},original.__name__,original.__defaults__)(contract)

def sequence(contract):
    old=pinned('package8-next-disabled-flow.py','9a2a04b21ef89fc809cd40dfd4d9153d24331491372d5dffe21d673bb8b455eb')
    # Eight preservation GETs (fourth+fifth, before+after) fit unchanged56HTTP
    # by reducing original40 polls to32; never add a second PATCH or retry.
    namespace={**old.__dict__,'integration':contract,'postcheck':postcheck(contract),'MAX_POLLS':32}
    methods={name:types.FunctionType(getattr(old.Once,name).__code__,namespace,name,
        getattr(old.Once,name).__defaults__) for name in ('__init__','run')}
    return type('CenterOnce',(),methods)

def preserved_adapter(original):
    class Preserved(original):
        def preserve_fifth(self):
            require(self.claimed and self.token is not None and self.snapshots in (1,2),'CENTER_PRESERVATION_ORDER')
            require((self.snapshots==1 and self.target_reads==1) or (self.snapshots==2 and self.collected),'CENTER_PRESERVATION_ORDER')
            service='/v2/projects/pal-safety-hub-staging/locations/us-central1/services/resumemyemployeelinkoperationv1'
            for label,path,key in (('preserveFifthRun',service,'run'),
                ('preserveFifthPolicy',service+':getIamPolicy?options.requestedPolicyVersion=3','policy')):
                self.budget(); require(self.http<56,'CENTER_HTTP_BUDGET'); self.http+=1
                self.last_route=label; self.last_http_status=None
                conn=http.client.HTTPSConnection('run.googleapis.com',timeout=30,context=ssl.create_default_context())
                try:
                    conn.request('GET',path,headers={'Authorization':'Bearer '+self.token,'Accept-Encoding':'identity'})
                    response=conn.getresponse()
                    if type(response.status) is int and 100<=response.status<=599: self.last_http_status=response.status
                    require(response.status==200 and response.getheader('Content-Encoding','identity')=='identity','CENTER_PRESERVATION_HTTP')
                    raw=response.read(CAP+1); require(len(raw)<=CAP,'CENTER_PRESERVATION_CAP')
                    value=self.upload.parse(raw); self.retain(f'http-{self.http:03}.json',value)
                    require(self.i.plan.corrected.init.same(value,self.i.SAVED_FIFTH[key]),'CENTER_FIFTH_RESOURCE_DRIFT')
                finally: conn.close()

        def snapshot(self):
            value=super().snapshot(); self.preserve_fifth(); return value
    return Preserved

def runtime():
    contract=integration(); previous=predecessor(); base=baseline(previous)
    flow=types.ModuleType('center_disabled_flow'); flow.integration=contract; flow.Once=sequence(contract)
    old=base.pinned('package8-next-disabled-cloud-adapter.py','b70ee1e5c46372181c3943fbbf3dd98b67b3472a435679a13aca191e58836f04')
    adapter=types.ModuleType('center_disabled_adapter'); adapter.__dict__.update(old.__dict__); adapter.EVIDENCE=REMOTE
    methods={name:types.FunctionType(f.__code__,adapter.__dict__,name,f.__defaults__,f.__closure__)
        for name,f in vars(old.Adapter).items() if type(f) is types.FunctionType}
    retention_source=previous.predecessor().retained_adapter
    retention=types.FunctionType(retention_source.__code__,{**retention_source.__globals__,'REMOTE':REMOTE},
        retention_source.__name__,retention_source.__defaults__)
    adapter.Adapter=preserved_adapter(previous.preserved_adapter(retention(type('CenterAdapter',(),methods))))
    return flow,adapter
