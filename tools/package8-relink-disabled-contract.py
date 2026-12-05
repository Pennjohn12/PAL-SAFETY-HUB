"""Unwired fourth-target policy. Saved third-target binding is mandatory.

No default completed pin, IO, deployment authority or assumed freshness.
A future exact capsule must pin the reverified saved-evidence binding before
separately approved fresh preflights or a one-target update can be considered.
"""
import hashlib
from pathlib import Path
import re
import types

NEXT='relinkEmployeeIdentityV1'
THIRD='revokeEmployeeLinkV1'
BASE_SHA='13521332695920fb5f8d8a0c5255e3e987263b247209feb0537428f8a66457b0'

def require(ok,reason):
    if not ok: raise ValueError(reason)

def baseline():
    path=Path(__file__).with_name('package8-revoke-disabled-contract.py'); raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==BASE_SHA,'RELINK_DEPENDENCY_PIN')
    m=types.ModuleType('relink_pinned_predecessor'); m.__file__=str(path)
    exec(compile(raw,str(path),'exec'),m.__dict__); return m

def binding(value):
    require(type(value) is dict and set(value)=={'schema','target','selectedSha256','readbackResultSha256'},'RELINK_BINDING_SCHEMA')
    require(value['schema']=='P8_COMPLETED_REVOKE_READBACK_V1' and value['target']==THIRD,'RELINK_BINDING_SCOPE')
    require(all(type(value[k]) is str and re.fullmatch('[0-9a-f]{64}',value[k]) and value[k]!='0'*64
                for k in ('selectedSha256','readbackResultSha256')),'RELINK_BINDING_DIGEST')
    return dict(value)

def integration(verified_binding):
    # Binding validation is not proof that the caller obtained evidence. This
    # pure builder is intentionally unwired; the saved-only recheck must derive
    # and freeze this binding, and a later capsule must hash-pin it explicitly.
    accepted=binding(verified_binding); base=baseline(); result=base.integration()
    result.NEXT=NEXT
    result.COMPLETED_PINS={**base.COMPLETED_PINS,THIRD:accepted['selectedSha256']}
    result.SAVED_READBACK_BINDING=accepted
    # All these existing functions resolve constants/peers in result.__dict__.
    # Original _projection now protects three completed and three untouched
    # functions, and requires exactly three/four P8 Run services before/after.
    require(result.identity()==result.identity(NEXT),'RELINK_TARGET_BINDING')
    return result

def postcheck(contract):
    require(type(contract) is types.ModuleType and contract.NEXT==NEXT,'RELINK_TARGET_ONLY')
    binding(contract.SAVED_READBACK_BINDING)
    original=baseline().postcheck
    namespace={**original.__globals__,'NEXT':NEXT}
    return types.FunctionType(original.__code__,namespace,original.__name__,original.__defaults__)(contract)

def sequence(contract):
    require(contract.NEXT==NEXT,'RELINK_TARGET_ONLY')
    base=baseline()
    old=base.pinned('package8-next-disabled-flow.py','9a2a04b21ef89fc809cd40dfd4d9153d24331491372d5dffe21d673bb8b455eb')
    namespace={**old.__dict__,'integration':contract,'postcheck':postcheck(contract)}
    methods={name:types.FunctionType(getattr(old.Once,name).__code__,namespace,name,
        getattr(old.Once,name).__defaults__) for name in ('__init__','run')}
    return type('UnwiredRelinkOnce',(),methods)
