"""Pure selected-preservation closure contract; no cloud executor or approval."""
import hashlib
import json
from pathlib import Path
import types

def require(ok):
    if not ok: raise ValueError('NEXT_PRESERVATION_CLOSURE_FAILED')

def integration():
    path=Path(__file__).with_name('package8-next-disabled-integration.py'); raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()=='4781dab9f49511d8162e45e3d5c93ff624db4ba5fb4e4c06180995dbd10dd380')
    module=types.ModuleType('next_preservation_integration'); module.__file__=str(path)
    exec(compile(raw,str(path),'exec'),module.__dict__); return module

def parse(raw):
    require(type(raw) is bytes and 0<len(raw)<=12582912)
    def pairs(items):
        require(len(items)==len(dict(items))); return dict(items)
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:require(False))

def verify(prepared,observation_raw,recheck_result,snapshot,target_before,target_after,run,policy,payload,source_metadata):
    """Caller must supply exact pinned saved files and unmodified fresh reads.

    Metadata equality is not compare-and-swap or proof of inherited IAM, source
    to image attestation, live user workflow or all-seven package completion.
    """
    i=integration(); same=i.plan.corrected.init.same
    expected={'status':'MATCH_NOT_ACCEPTANCE','reason':'SAVED_PROVIDER_CHECKS_MATCH','stage':'POSTCHECK',
        'savedEvidenceOnly':True,'observationSha256':hashlib.sha256(observation_raw).hexdigest(),
        'credentialsUsed':False,'apiRequests':0,'operationCarrierReconstructed':True,
        'failureTimeObservation':False,'finalPreservationVerified':False,'releaseReady':False}
    require(same(recheck_result,expected))
    observation=parse(observation_raw)
    require(type(observation) is dict and set(observation)=={'observedAt','values','operationCarrierReconstructedFromSavedProjection','failureTimeObservations'}
            and observation['operationCarrierReconstructedFromSavedProjection'] is True
            and observation['failureTimeObservations'] is False)
    values=observation['values']
    require(type(values) is dict and set(values)=={'after','run','policy','build','revision','managed_metadata'})
    require(type(target_before) is dict and type(target_after) is dict and type(run) is dict and type(policy) is dict)
    require(target_before.get('name')==i.identity() and same(target_before,target_after)
            and same(target_after,values['after']) and same(run,values['run']) and same(policy,values['policy']))
    # Preserve the original private-policy meaning, not just arbitrary equality.
    require(set(policy)<={'bindings','etag','version'} and not policy.get('bindings',[])
            and ('version' not in policy or type(policy['version']) is int and policy['version'] in (1,3)))
    preserved=i.verify_final(prepared,snapshot,target_after,payload,source_metadata)
    return {'status':'LOCAL_SELECTED_PRESERVATION_CLOSURE_MATCH',
        'protectedSha256':preserved['protectedSha256'],
        'targetSelectedSha256':preserved['targetSelectedSha256'],
        'sixOtherFunctionsPreserved':True,'selectedNonP8AndAuthorityMatched':True,
        'targetRunAndDirectPolicyEqualSaved':True,'twoTargetReadsEqualSaved':True,
        'savedObservationSha256':expected['observationSha256'],
        'freshObservationProvenanceVerified':False,'apiCompareAndSwap':False,
        'fullInheritedIamVerified':False,'independentImageAttestationVerified':False,
        'sourceToImageAttestationVerified':False,'package8Complete':False,'releaseReady':False,
        'nextFunctionAuthorized':False,'buildAuthorized':False}
