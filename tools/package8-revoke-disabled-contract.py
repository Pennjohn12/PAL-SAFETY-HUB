"""Offline third-target contract; no credentials, transport or build authority.

Historical first/second-target validators remain byte-identical. A private
namespace reuses their generic checks while protecting both verified targets.
Only revoke is eligible; future targets require another reviewed checkpoint.
"""
import hashlib
from pathlib import Path
import types

NEXT='revokeEmployeeLinkV1'
COMPLETED_PINS={
    'createEmployeeLinkPendingV1':'9bae88c9451b29399fb2b8314544fc34eb4f7a0c3baaa4202bf8ed0f37153f12',
    'approveEmployeeLinkV1':'543ae3f3ec899d7f5341e9a6e7da494463335988f5133db5e00c382b1e021d4b',
}
REMOTE=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902/next-disabled-revoke-20261022-v1')


def require(ok,reason):
    if not ok: raise ValueError(reason)


def pinned(name,sha):
    path=Path(__file__).with_name(name); raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==sha,'REVOKE_CONTRACT_PIN')
    module=types.ModuleType(name); module.__file__=str(path)
    exec(compile(raw,str(path),'exec'),module.__dict__)
    return module


def _identity(target=None):
    if target is None: target=NEXT
    require(type(target) is str and target==NEXT,'NEXT_TARGET_ONLY')
    return f'projects/{flow.plan.PROJECT}/locations/us-central1/functions/{target}'


def _projection(snapshot,after=False):
    require(type(snapshot) is dict and set(snapshot)==SNAPSHOT_KEYS,'SNAPSHOT_SCOPE')
    require(type(after) is bool,'PROJECTION_PHASE')
    out=authority_projection(snapshot); normalized={}
    for label,(count,sha) in BASELINES.items():
        records,_,flags=flow.context.normalize(label,snapshot[label])
        require((flags['nonP8Count'],flags['nonP8Sha256'])==(count,sha),'NON_P8_DRIFT')
        excluded=identity() if label=='FUNCTIONS_INVENTORY' else NEXT.lower() if label=='RUN_CENTRAL' else None
        out[label]=flow.plan.digest([r for r in records if r['name']!=excluded])
        normalized[label]=records
    functions=snapshot['FUNCTIONS_INVENTORY']
    names=[r['name'] for r in functions]; parent=identity().rsplit('/',1)[0]+'/'
    require(len(functions)==29 and len(set(names))==len(names)
            and {n for n in names if n.rsplit('/',1)[-1] in flow.context.NAMES}
            =={parent+n for n in flow.context.NAMES},'SEVEN_FUNCTION_SCOPE')
    by_name=dict(zip(names,functions,strict=True))
    for name in flow.context.NAMES:
        selected,flags=flow.context.function_record(by_name[parent+name],name)
        if name in COMPLETED_PINS:
            require(flow.plan.digest(selected)==COMPLETED_PINS[name] and flags['state']=='ACTIVE'
                    and all(flags[k] for k in ('node22','codebase','runtimeIdentity','disabled')),'COMPLETED_TARGET_DRIFT')
        elif name!=NEXT or not after:
            require(flow.plan.digest(selected)==plan.TARGET_PINS[name],'UNTOUCHED_TARGET_DRIFT')
    present={r['name'] for r in normalized['RUN_CENTRAL'] if r['name'] in {n.lower() for n in flow.context.NAMES}}
    expected={n.lower() for n in COMPLETED_PINS}
    if after: expected.add(NEXT.lower())
    require(present==expected,'P8_SERVICE_SCOPE')
    return out


def integration():
    old=pinned('package8-next-disabled-integration.py',
               '4781dab9f49511d8162e45e3d5c93ff624db4ba5fb4e4c06180995dbd10dd380')
    result=types.ModuleType('revoke_disabled_integration')
    result.__dict__.update(old.__dict__)
    result.NEXT=NEXT; result.COMPLETED_PINS=dict(COMPLETED_PINS)
    # Every reused function resolves peers/constants in this same private dict.
    # In particular identity's old default must not retain the approve target.
    for name in ('authority_projection','prepare','verify_before_patch','verify_final','operation','readback_paths'):
        original=getattr(old,name)
        result.__dict__[name]=types.FunctionType(original.__code__,result.__dict__,name,
                                                original.__defaults__,original.__closure__)
    result.identity=types.FunctionType(_identity.__code__,result.__dict__,'identity',_identity.__defaults__)
    result.projection=types.FunctionType(_projection.__code__,result.__dict__,'projection',_projection.__defaults__)
    return result


def postcheck(contract):
    require(type(contract) is types.ModuleType and contract.NEXT==NEXT,'NEXT_TARGET_ONLY')
    corrected=pinned('package8-next-results-recheck.py',
                     '14624de510a2ae28688ac0d720c825e70fc340151cdc22b3ffb4042a9c5a746b')
    path=Path(__file__).with_name('package8-next-disabled-postcheck.py')
    checker=corrected.corrected_verifier(path.read_bytes(),path)
    original=checker.pinned

    def dependency(name,sha):
        if name=='package8-next-disabled-integration.py':
            require(sha==checker.INTEGRATION_SHA,'REVOKE_CONTRACT_PIN')
            return contract
        return original(name,sha)

    checker.pinned=dependency
    return checker


def sequence(contract):
    """Same bounded one-use orchestration, with no default IO implementation."""
    old=pinned('package8-next-disabled-flow.py',
               '9a2a04b21ef89fc809cd40dfd4d9153d24331491372d5dffe21d673bb8b455eb')
    namespace={**old.__dict__,'integration':contract,'postcheck':postcheck(contract)}
    methods={name:types.FunctionType(getattr(old.Once,name).__code__,namespace,name,
                                    getattr(old.Once,name).__defaults__)
             for name in ('__init__','run')}
    return type('RevokeOnce',(),methods)


def runtime():
    """Definitions only. Caller still owes an exact approved decision and IO."""
    contract=integration()
    flow=types.ModuleType('revoke_disabled_flow')
    flow.integration=contract; flow.Once=sequence(contract)
    old=pinned('package8-next-disabled-cloud-adapter.py',
               'b70ee1e5c46372181c3943fbbf3dd98b67b3472a435679a13aca191e58836f04')
    adapter=types.ModuleType('revoke_disabled_adapter'); adapter.__dict__.update(old.__dict__)
    adapter.EVIDENCE=REMOTE
    methods={}
    for name,original in vars(old.Adapter).items():
        if type(original) is types.FunctionType:
            methods[name]=types.FunctionType(original.__code__,adapter.__dict__,name,
                                             original.__defaults__,original.__closure__)
    adapter.Adapter=type('RevokeAdapter',(),methods)
    return flow,adapter
