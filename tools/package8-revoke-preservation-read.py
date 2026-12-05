"""One read-only post-failure preservation check; no update/retry authority.

Reuse the pinned 18-command/7-GET collector, original revoke contract and
preflight. Failed-target state is explicitly NOT successful deployment credit.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import types

PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
CAPSULE=PARENT/'next-disabled-revoke-20261022-v1'
ROOT=PARENT/'revoke-preservation-47908aa'
CORE_PIN=(13750,'1f28774b16aa6515358e5d71239ef44b95475acfada6c5ac636834025ed520cd')
MANIFEST_PIN=(3106,'2cf3e6ea413a5f413e28eb2ff5fba5efe80a941c6ee3784aad427100aecfc9be')
STARTUP=PARENT/'revoke-startup-diagnostic-84aa826'
FUNCTION_SHA='9fd0a54785bf554477f39a809c8e9b5cc897d756c7a8201065c5e9bd872dc071'
SERVICE_SHA='7624357c91862a94507a4b57acd94afc089e03ceab3254a808c60fef2b90932a'


def require(ok):
    if not ok: raise ValueError('POSTFAIL_PRESERVATION_FAILED')


def core():
    path=ROOT/'preservation-core.py'; require(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd); require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid()
            and stat.S_IMODE(a.st_mode)==0o600 and a.st_size==CORE_PIN[0])
        with os.fdopen(fd,'rb',closefd=False) as f: raw=f.read(CORE_PIN[0]+1)
        b=os.fstat(fd); require((len(raw),hashlib.sha256(raw).hexdigest())==CORE_PIN
            and all(getattr(a,k)==getattr(b,k) for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
    finally: os.close(fd)
    c=types.ModuleType('pinned_preservation_core'); c.__file__=str(path)
    exec(compile(raw,str(path),'exec'),c.__dict__); c.ROOT=ROOT
    return c


def target_binding(i,value,saved):
    require(type(value) is dict and type(saved) is dict and value.get('name')==saved.get('name')==i.identity())
    require(set(saved)=={'name','state','updateTime','serviceConfig','buildConfig'})
    require(value.get('state')==saved['state'] and value.get('state')=='FAILED'
            and value.get('updateTime')==saved['updateTime'])
    require(type(saved['serviceConfig']) is dict and 'service' in saved['serviceConfig'] and set(saved['serviceConfig'])<={'service','revision'}
            and type(saved['buildConfig']) is dict and set(saved['buildConfig'])=={'runtime','entryPoint'})
    for group in ('serviceConfig','buildConfig'):
        require(type(value.get(group)) is dict)
        require(all(value[group].get(k)==v for k,v in saved[group].items()))
    require(saved['buildConfig']=={'runtime':'nodejs22','entryPoint':'revokeEmployeeLinkV1'})
    selected,flags=i.flow.context.function_record(value,i.NEXT)
    require(all(flags[k] for k in ('node22','codebase','runtimeIdentity','disabled')))
    return selected


def close(i,prepared,snapshot,before,after,source,run,policy,saved_function,saved_service):
    same=i.plan.corrected.init.same
    left=target_binding(i,before,saved_function); right=target_binding(i,after,saved_function)
    require(same(before,after) and same(left,right))
    records=[r for r in snapshot['FUNCTIONS_INVENTORY'] if r.get('name')==i.identity()]
    require(len(records)==1 and same(i.flow.context.function_record(records[0],i.NEXT)[0],right))
    projection=i.projection(snapshot,after=True)
    require(same(prepared['protected'],projection))
    require(same(source,dict(i.plan.SOURCE_METADATA)))
    service='projects/pal-safety-hub-staging/locations/us-central1/services/revokeemployeelinkv1'
    normalize=lambda v:i.flow.plan.resource(v,'services')
    require(type(run) is dict and normalize(run.get('name'))==service and type(saved_service) is dict)
    require({'name','updateTime','latestCreatedRevision','terminalCondition'}<=set(saved_service)
            and set(saved_service)<={'name','updateTime','latestCreatedRevision','latestReadyRevision','terminalCondition','conditions'})
    require(same({k:run.get(k) for k in saved_service},saved_service))
    require(run.get('reconciling',False) is False and saved_service['terminalCondition'].get('state')=='CONDITION_FAILED')
    require(type(policy) is dict and set(policy)<={'version','etag','bindings'} and not policy.get('bindings',[])
            and ('version' not in policy or type(policy['version']) is int and policy['version'] in (1,3)))
    return {'status':'POSTFAIL_SELECTED_PRESERVATION_MATCH','protectedSha256':i.flow.plan.digest(projection),
            'twoCompletedTargetsPreserved':True,'fourUntouchedTargetsPreserved':True,
            'selectedNonP8AndAuthorityMatched':True,'failedTargetUnchangedDuringCheck':True,
            'failedServiceSameSavedRevisionAndStatus':True,'failedServiceDirectPolicyPrivate':True,
            'sourceMetadataMatched':True,'targetRemainsFailed':True,'fullInheritedIamVerified':False,
            'imageAttestationVerified':False,'thirdTargetAccepted':False,'retryAllowed':False,
            'package8Complete':False,'releaseReady':False}


def collect(io,i,prepared,saved_function,saved_service):
    io.session(); io.phase='TARGET_BEFORE'
    before=io._exchange('TARGET_BEFORE'); io.target_reads=1
    target_binding(i,before,saved_function)
    io.phase='SNAPSHOT'; snapshot=io.snapshot()
    io.phase='SOURCE'; source=io._exchange('SOURCE')
    io.phase='RUN'; run=io._exchange('RUN')
    io.phase='POLICY'; policy=io._exchange('POLICY')
    io.phase='TARGET_AFTER'; after=io._exchange('TARGET_AFTER')
    require(io.cli==18 and io.dispatched==18 and io.http==7 and not io.queue)
    io.phase='CLOSURE'
    return close(i,prepared,snapshot,before,after,source,run,policy,saved_function,saved_service)


def assets(c):
    for p in (PARENT,CAPSULE,STARTUP,ROOT): c.directory(p)
    manifest=c.parse(c.read(CAPSULE/'dependencies.json',MANIFEST_PIN))
    require(type(manifest) is dict and len(manifest)==26 and all(type(n) is str and n and '\\' not in n and ':' not in n
            and all(p not in ('','.','..') for p in n.split('/')) for n in manifest))
    raw={n:c.read(CAPSULE/n,pin) for n,pin in manifest.items()}
    contract=c.definitions(raw['tools/package8-revoke-disabled-contract.py'],'revoke_contract',CAPSULE/'tools/package8-revoke-disabled-contract.py')
    i=contract.integration()
    backend=c.definitions(raw['tools/package8-disabled-readback-diagnostic.py'],'preservation_transport',CAPSULE/'tools/package8-disabled-readback-diagnostic.py')
    backend.ROOT=ROOT
    session_path=PARENT/'next-disabled-approve-diagnosis-2d1ce3e/diagnostic.py'
    session_raw=c.read(session_path,(14345,'d7e8bd20b38e27e036d38541d40a791c01cfb8e6b4e5230c9180d0b39602e7f5'))
    session=c.method(session_raw,(14345,'d7e8bd20b38e27e036d38541d40a791c01cfb8e6b4e5230c9180d0b39602e7f5'),'ReadOnly','session')
    snapshot=c.method(raw['tools/package8-next-disabled-cloud-adapter.py'],
        (13533,'b70ee1e5c46372181c3943fbbf3dd98b67b3472a435679a13aca191e58836f04'),'Adapter','snapshot')
    def pinned(path,sha):
        body=c.read(path); require(hashlib.sha256(body).hexdigest()==sha); return c.parse(body)
    pins=c.parse(c.read(STARTUP/'input-pins.json'))
    require(type(pins) is dict and set(pins)=={'operationObservationSha256','patchAttemptSha256','preflightSha256'})
    prepared=pinned(CAPSULE/'preflight.json',pins['preflightSha256'])
    payload=c.read(PARENT/'readonly-managed-source-bytes-6dcf5a2-source.zip',
        (154004,'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6'))
    i.verify_before_patch(prepared,prepared['request']['before'],payload,dict(i.plan.SOURCE_METADATA))
    saved_function=pinned(STARTUP/'function.json',FUNCTION_SHA)
    saved_service=pinned(STARTUP/'service.json',SERVICE_SHA)
    return i,backend,session,snapshot,prepared,saved_function,saved_service


def main(argv=None):
    c=None; io=None; stage='LOCAL'; status='STOP'
    try:
        args=sys.argv[1:] if argv is None else argv
        require(len(args)==2 and args[0]=='--sha256' and re.fullmatch('[0-9a-f]{64}',args[1]))
        c=core(); require(Path(__file__)==ROOT/'reader.py')
        for p in (PARENT,ROOT): c.directory(p)
        c.read(ROOT/'reader.py',((ROOT/'reader.py').lstat().st_size,args[1]))
        require({p.name for p in ROOT.iterdir()}=={'reader.py','preservation-core.py'})
        stage='ASSETS'; i,backend,session,snapshot,prepared,saved_function,saved_service=assets(c)
        c.save('attempt.claim',{'readOnly':True,'target':i.identity(),'attemptConsumed':True,'retryAllowed':False})
        c.save('input-pins.json',{'preflightSha256':hashlib.sha256(c.read(CAPSULE/'preflight.json')).hexdigest(),
            'savedFunctionSha256':FUNCTION_SHA,'savedServiceSha256':SERVICE_SHA})
        io=c.Collector(i,backend,session,snapshot); stage='COLLECTION'
        result=collect(io,i,prepared,saved_function,saved_service)
        c.save('result.json',{'checks':result,'cli':io.cli,'http':io.http,'releaseReady':False,'retryAllowed':False})
        stage='COMPLETE'; status='POSTFAIL_PRESERVATION_MATCH'
    except Exception:
        if io is not None: stage=io.phase
        if c is not None:
            try: c.save('result.json',{'status':'STOP','stage':stage,'releaseReady':False,'retryAllowed':False})
            except Exception: pass
    finally:
        if io is not None: io.token=None
    allowed={'LOCAL','ASSETS','COLLECTION','SESSION','ACCOUNT','CONTEXT','PROJECT','TOKEN','TARGET_BEFORE','SNAPSHOT','SOURCE','RUN','POLICY','TARGET_AFTER','CLOSURE','COMPLETE'}
    print('P8_REVOKE_PRESERVATION_RESULT|'+status)
    print('P8_REVOKE_PRESERVATION_STAGE|'+(stage if stage in allowed else 'LOCAL'))
    print('P8_REVOKE_PRESERVATION_COUNTS|CLI='+str(io.cli if io else 0)+'|HTTP='+str(io.http if io else 0))
    print('P8_REVOKE_PRESERVATION_BOUNDARY build=False grants=False appData=False retry=False release=False')
    return 0 if status=='POSTFAIL_PRESERVATION_MATCH' else 1


if __name__=='__main__': raise SystemExit(main())
