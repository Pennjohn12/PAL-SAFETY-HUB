"""Pure local remaining-six request preparation; no executor or authorization.

Fresh metadata/target observations must come from a future approved collector.
No original-upload fallback, first-target retry, grant, batch or state coercion.
"""
import copy
from pathlib import Path
import hashlib
import types
from types import MappingProxyType


def require(ok,reason):
    if not ok: raise ValueError(reason)


def pinned(name,sha):
    path=Path(__file__).with_name(name); raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==sha,'DEPENDENCY_PIN')
    module=types.ModuleType(name); module.__file__=str(path)
    exec(compile(raw,str(path),'exec'),module.__dict__); return module


corrected=pinned('package8-corrected-update-plan.py','f27bdaf0358b857801379fed3df642cce85cf229e07236feddd1bf4b5131cc84')
historical=pinned('package8-sdk14-first-update-flow.py','10d646d55ca8196a177d2fcd628cf19740324b8c567afdd399a8c7d0fb11ff07')
TARGET_PINS=MappingProxyType(dict(zip(historical.context.NAMES[1:],historical.SIBLING_PINS,strict=True)))
SOURCE=MappingProxyType({'bucket':'gcf-v2-sources-353920863212-us-central1',
    'object':'createEmployeeLinkPendingV1/function-source.zip','generation':'1792517980861774'})
SOURCE_METADATA=MappingProxyType({'bucket':SOURCE['bucket'],'name':SOURCE['object'],'generation':SOURCE['generation'],
    'size':'154004','md5Hash':'e3UtszZC1GuaJ+8fw5CWAg==','contentType':'application/zip'})


def prepare_request(target,before,payload,source_metadata):
    require(type(target) is str and target in TARGET_PINS,'REMAINING_TARGET_ONLY')
    require(type(before) is dict,'TARGET_SCHEMA')
    name=f'projects/pal-safety-hub-staging/locations/us-central1/functions/{target}'
    require(before.get('name')==name,'TARGET_IDENTITY')
    selected={key:before.get(key) for key in corrected.SELECTED}
    require(corrected.digest(selected)==TARGET_PINS[target],'EXACT_PRIOR_PIN')
    # The exact prior hash binds state as well: neither allowed spelling is
    # synthesized, and a state transition cannot pass an unchanged hash gate.
    require(before.get('state') in ('FAILED','UNKNOWN') and before.get('environment')=='GEN_2','PRIOR_STATE')
    build=before.get('buildConfig'); labels=before.get('labels')
    require(type(build) is dict and build.get('runtime')=='nodejs22' and build.get('entryPoint')==target
            and build.get('environmentVariables')=={'GOOGLE_NODE_RUN_SCRIPTS':''},'PRIOR_BUILD')
    require(type(labels) is dict and labels.get('firebase-functions-codebase')=='employee-link-v1'
            and labels.get('deployment-tool')=='cli-firebase' and labels.get('deployment-callable')=='true'
            and 'deployment-codebase' not in labels,'OWNERSHIP')
    require(type(source_metadata) is dict and corrected.init.same(source_metadata,dict(SOURCE_METADATA)),
            'EXACT_MANAGED_METADATA')
    content=corrected.content(payload)
    desired=corrected.init.desired_service(target,corrected.CONFIG)
    _,missing=corrected.init.validate_prior_service(before,desired)
    body={'name':name,'buildConfig':{'source':{'storageSource':dict(SOURCE)},
          'serviceAccount':corrected.init.contract.WORKER,'dockerRepository':corrected.init.contract.REPOSITORY},
          'serviceConfig':desired,'labels':{**labels,corrected.init.contract.HASH_LABEL:content['cliEndpointHash']}}
    return {'status':'LOCAL_REMAINING_DISABLED_REQUEST_PREPARED','target':target,'before':copy.deepcopy(before),
            'beforeSelectedSha256':TARGET_PINS[target],'body':body,'mask':','.join(corrected.init.MASK),
            'initializedFields':missing,'reviewedZipSha256':corrected.ZIP_SHA,
            'candidateSourceMetadataSha256':corrected.digest(source_metadata),
            'sourceReuseAuthorized':False,'sourceIntegrityVerified':False,'builderEffectiveAccessVerified':False,
            'freshObservationVerified':False,'apiCompareAndSwap':False,'buildAuthorized':False,
            'deploymentAuthorized':False,'nextFunctionAuthorized':False,'package8Complete':False,'releaseReady':False}


def verify_repeated_observation(request,immediately_before,payload,source_metadata):
    require(type(request) is dict and corrected.init.same(request.get('before'),immediately_before),'PRIOR_CHANGED')
    expected=prepare_request(request.get('target'),immediately_before,payload,source_metadata)
    require(corrected.init.same(request,expected),'REQUEST_CHANGED')
    return {'status':'LOCAL_REPEATED_OBSERVATION_MATCH','requestSha256':corrected.digest(request['body']),
            'buildAuthorized':False,'sourceReuseAuthorized':False,'freshObservationVerified':False,
            'apiCompareAndSwap':False,'releaseReady':False}
