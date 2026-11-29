"""Seventh disabled-only target; inherited immutable evidence, no default executor."""
import copy
import hashlib
import http.client
from pathlib import Path
import ssl
import types

NEXT='submitLinkedEmployeeFieldFormV2'
SIXTH='getMyLinkedEmployeeCenterV2'
PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
SAVED=PARENT/'next-disabled-center-9032404'
REMOTE=PARENT/'next-disabled-field-2386802'
SIXTH_PIN='60d01652f3eef21ad3e10062462ac7011776b739942c0a3b16600283aae0a74c'
TARGET_PIN='aa822278703e71bcef0b0d0fb1399242299ec47675f377f4d269224ce34e6200'
RECEIPT_SHA='7392c2f7dde89330aa77b8cef24f624b574a8684ad3a07bc08ee2d5f0ca075d4'
OBSERVATION_SHA='2db0b68d8d112f4a5f9208a685fb37e405ff8b947c45b8196c97e9cf1b795ed4'
PROTECTED_PIN='60893b8a62791dc4817ce56c4cf6f635ea44dda5b19c0e47c4daf35f1e3e2799'
CAP=2097152

def require(ok,reason):
    if not ok: raise ValueError(reason)

def pinned(name,sha):
    path=Path(__file__).with_name(name); raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==sha,'FIELD_DEPENDENCY_PIN')
    m=types.ModuleType(name); m.__file__=str(path)
    exec(compile(raw,str(path),'exec'),m.__dict__); return m

def predecessor():
    return pinned('package8-center-disabled-contract.py','9f78838674332751335de42480d55192c081234f7764dfe294efecd34b5d5f3a')

def baseline(previous): return previous.baseline(previous.predecessor())

def prior():
    previous=predecessor()
    # Reuse the original complete fifth-generation loader algorithm directly.
    # Do not recursively clone the sixth loader that itself wraps that algorithm.
    original=previous.predecessor().prior
    namespace={**original.__globals__,'NEXT':NEXT,'SAVED':SAVED,'FOURTH':SIXTH,'FOURTH_PIN':SIXTH_PIN,
        'TARGET_PIN':TARGET_PIN,'RECEIPT_SHA':RECEIPT_SHA,'OBSERVATION_SHA':OBSERVATION_SHA,
        'predecessor':lambda:previous,'pinned':pinned}
    return types.FunctionType(original.__code__,namespace,'field_saved_prior')()

def integration():
    saved=prior(); previous=predecessor(); previous_integration=previous.integration()
    generic=baseline(previous).integration(); generic.NEXT=NEXT
    generic.COMPLETED_PINS={**previous_integration.COMPLETED_PINS,SIXTH:SIXTH_PIN}
    generic.SAVED_FOURTH=copy.deepcopy(previous_integration.SAVED_FOURTH)
    generic.SAVED_FIFTH=copy.deepcopy(previous_integration.SAVED_FIFTH)
    generic.SAVED_SIXTH=copy.deepcopy(saved)
    plan=types.ModuleType('field_pinned_request_plan'); plan.__dict__.update(generic.plan.__dict__)
    original=generic.plan.prepare_request
    def request(target,before,payload,source_metadata):
        require(target==NEXT,'FIELD_TARGET_ONLY')
        require(all(plan.corrected.init.same(before.get(k),saved['before'].get(k)) for k in plan.corrected.SELECTED),
            'FIELD_REQUEST_INPUT_DRIFT')
        value=original(target,before,payload,source_metadata)
        require(value['beforeSelectedSha256']==TARGET_PIN,'FIELD_TARGET_PIN')
        return value
    plan.prepare_request=request
    f=generic.plan.verify_repeated_observation
    plan.verify_repeated_observation=types.FunctionType(f.__code__,plan.__dict__,f.__name__,f.__defaults__)
    result=types.ModuleType('field_disabled_integration'); result.__dict__.update(generic.__dict__); result.plan=plan
    for name in ('authority_projection','prepare','verify_before_patch','verify_final','operation','readback_paths'):
        f=getattr(generic,name)
        result.__dict__[name]=types.FunctionType(f.__code__,result.__dict__,name,f.__defaults__,f.__closure__)
    def projection(snapshot,after=False):
        if not after:
            preserved=previous_integration.projection(snapshot,after=True)
            require(generic.flow.plan.digest(preserved)==PROTECTED_PIN,'FIELD_PRIOR_PROTECTED_DRIFT')
        return generic.projection(snapshot,after)
    result.projection=projection
    return result

def postcheck(contract):
    require(contract.NEXT==NEXT,'FIELD_TARGET_ONLY')
    original=baseline(predecessor()).postcheck
    return types.FunctionType(original.__code__,{**original.__globals__,'NEXT':NEXT},original.__name__,original.__defaults__)(contract)

def sequence(contract):
    old=pinned('package8-next-disabled-flow.py','9a2a04b21ef89fc809cd40dfd4d9153d24331491372d5dffe21d673bb8b455eb')
    # Twelve preservation GETs (fourth+fifth+sixth, before+after) fit56HTTP
    # by reducing original40 polls to28; never add a second PATCH or retry.
    namespace={**old.__dict__,'integration':contract,'postcheck':postcheck(contract),'MAX_POLLS':28}
    methods={name:types.FunctionType(getattr(old.Once,name).__code__,namespace,name,
        getattr(old.Once,name).__defaults__) for name in ('__init__','run')}
    return type('FieldOnce',(),methods)

def preserved_adapter(original):
    class Preserved(original):
        def preserve_sixth(self):
            require(self.claimed and self.token is not None and self.snapshots in (1,2),'FIELD_PRESERVATION_ORDER')
            require((self.snapshots==1 and self.target_reads==1) or (self.snapshots==2 and self.collected),'FIELD_PRESERVATION_ORDER')
            service='/v2/projects/pal-safety-hub-staging/locations/us-central1/services/getmylinkedemployeecenterv2'
            for label,path,key in (('preserveSixthRun',service,'run'),
                ('preserveSixthPolicy',service+':getIamPolicy?options.requestedPolicyVersion=3','policy')):
                self.budget(); require(self.http<56,'FIELD_HTTP_BUDGET'); self.http+=1
                self.last_route=label; self.last_http_status=None
                conn=http.client.HTTPSConnection('run.googleapis.com',timeout=30,context=ssl.create_default_context())
                try:
                    conn.request('GET',path,headers={'Authorization':'Bearer '+self.token,'Accept-Encoding':'identity'})
                    response=conn.getresponse()
                    if type(response.status) is int and 100<=response.status<=599: self.last_http_status=response.status
                    require(response.status==200 and response.getheader('Content-Encoding','identity')=='identity','FIELD_PRESERVATION_HTTP')
                    raw=response.read(CAP+1); require(len(raw)<=CAP,'FIELD_PRESERVATION_CAP')
                    value=self.upload.parse(raw); self.retain(f'http-{self.http:03}.json',value)
                    require(self.i.plan.corrected.init.same(value,self.i.SAVED_SIXTH[key]),'FIELD_SIXTH_RESOURCE_DRIFT')
                finally: conn.close()

        def snapshot(self):
            value=super().snapshot(); self.preserve_sixth(); return value
    return Preserved

def runtime():
    contract=integration(); previous=predecessor(); base=baseline(previous)
    flow=types.ModuleType('field_disabled_flow'); flow.integration=contract; flow.Once=sequence(contract)
    old=base.pinned('package8-next-disabled-cloud-adapter.py','b70ee1e5c46372181c3943fbbf3dd98b67b3472a435679a13aca191e58836f04')
    adapter=types.ModuleType('field_disabled_adapter'); adapter.__dict__.update(old.__dict__); adapter.EVIDENCE=REMOTE
    methods={name:types.FunctionType(f.__code__,adapter.__dict__,name,f.__defaults__,f.__closure__)
        for name,f in vars(old.Adapter).items() if type(f) is types.FunctionType}
    retention_source=previous.predecessor().predecessor().retained_adapter
    retention=types.FunctionType(retention_source.__code__,{**retention_source.__globals__,'REMOTE':REMOTE},
        retention_source.__name__,retention_source.__defaults__)
    adapter.Adapter=preserved_adapter(previous.preserved_adapter(previous.predecessor().preserved_adapter(retention(type('FieldAdapter',(),methods)))))
    return flow,adapter
