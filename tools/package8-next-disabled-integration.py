"""Pure next-target preflight/preservation and bounded readback identities.

No transport, mutation entry point or approval. The successful first Function
is protected, not retried. Historical evidence/validators remain unchanged.
"""
import ast
import copy
from pathlib import Path
import types


def require(ok, reason):
    if not ok: raise ValueError(reason)


def load_plan():
    import hashlib
    path=Path(__file__).with_name('package8-remaining-disabled-target-plan.py')
    raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()=='990987265da80d072112bf4c2e5fe7816ef03afda1a2619f3896ff0bf48aa87f','INTEGRATION_PIN')
    module=types.ModuleType('next_request_plan'); module.__file__=str(path)
    exec(compile(raw,str(path),'exec'),module.__dict__)
    return module


plan=load_plan()
flow=plan.historical
NEXT='approveEmployeeLinkV1'
FIRST=flow.context.NAMES[0]
FIRST_PIN='9bae88c9451b29399fb2b8314544fc34eb4f7a0c3baaa4202bf8ed0f37153f12'
AUTHORITY_PINS={**flow.POLICY_PINS,'uploadPolicy':'17c7244f263787757b414c15a9d5e166ed9c1b195bcb26dc67dc656f454e94ea'}
RUNTIME_PIN=flow.RUNTIME_PIN
BASELINES=dict(flow.BASELINES)
SNAPSHOT_KEYS=flow.SNAPSHOT_KEYS-{'sourceMetadata'}


def identity(target=NEXT):
    require(type(target) is str and target==NEXT,'NEXT_TARGET_ONLY')
    return f'projects/{flow.plan.PROJECT}/locations/us-central1/functions/{target}'


def authority_projection(snapshot):
    """Reuse the exact prior authority checks, without obsolete upload access.

Inventory checks are replaced explicitly below: the first target now exists
and must be protected while exactly the next target is excluded from equality.
"""
    import hashlib
    raw=Path(flow.__file__).read_bytes()
    require(hashlib.sha256(raw).hexdigest()=='10d646d55ca8196a177d2fcd628cf19740324b8c567afdd399a8c7d0fb11ff07','INTEGRATION_PIN')
    nodes=[n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name=='protected']
    require(len(nodes)==1,'INTEGRATION_PIN')
    node=copy.deepcopy(nodes[0])
    projection=ast.dump(ast.parse("out['sourceMetadata'] = plan.digest(SOURCE_REVIEW.object_record(snapshot['sourceMetadata']))").body[0])
    remove=[n for n in node.body if ast.dump(n)==projection
            or isinstance(n,ast.For) and ast.unparse(n.iter)=='BASELINES.items()'
            or isinstance(n,ast.If) and ast.unparse(n.test)=='before is not None']
    require(len(remove)==3,'INTEGRATION_PIN')
    node.body=[n for n in node.body if n not in remove]
    namespace={**flow.__dict__,'SNAPSHOT_KEYS':SNAPSHOT_KEYS,'POLICY_PINS':AUTHORITY_PINS,'RUNTIME_PIN':RUNTIME_PIN}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[node],type_ignores=[])),'<next-authority-projection>','exec'),namespace)
    return namespace['protected'](snapshot)


def projection(snapshot, after=False):
    require(type(snapshot) is dict and set(snapshot)==SNAPSHOT_KEYS,'SNAPSHOT_SCOPE')
    require(type(after) is bool,'PROJECTION_PHASE')
    out=authority_projection(snapshot)
    normalized={}
    for label,(count,sha) in BASELINES.items():
        records,_,flags=flow.context.normalize(label,snapshot[label])
        require((flags['nonP8Count'],flags['nonP8Sha256'])==(count,sha),'NON_P8_DRIFT')
        excluded=identity() if label=='FUNCTIONS_INVENTORY' else NEXT.lower() if label=='RUN_CENTRAL' else None
        out[label]=flow.plan.digest([r for r in records if r['name']!=excluded])
        normalized[label]=records
    functions=snapshot['FUNCTIONS_INVENTORY']
    by_name={r['name']:r for r in functions}
    require(len(functions)==29 and {r['name'] for r in functions if r['name'].rsplit('/',1)[-1] in flow.context.NAMES}
            =={identity().rsplit('/',1)[0]+'/'+n for n in flow.context.NAMES},'SEVEN_FUNCTION_SCOPE')
    for name in flow.context.NAMES:
        value=by_name[identity().rsplit('/',1)[0]+'/'+name]
        selected,flags=flow.context.function_record(value,name)
        if name==FIRST:
            require(flow.plan.digest(selected)==FIRST_PIN and flags['state']=='ACTIVE'
                    and all(flags[k] for k in ('node22','codebase','runtimeIdentity','disabled')),'FIRST_TARGET_DRIFT')
        elif name!=NEXT or not after:
            require(flow.plan.digest(selected)==plan.TARGET_PINS[name],'UNTOUCHED_TARGET_DRIFT')
    present={r['name'] for r in normalized['RUN_CENTRAL'] if r['name'] in {n.lower() for n in flow.context.NAMES}}
    require(present==({FIRST.lower(),NEXT.lower()} if after else {FIRST.lower()}),'P8_SERVICE_SCOPE')
    return out


def prepare(before,snapshot,payload,source_metadata):
    request=plan.prepare_request(NEXT,before,payload,source_metadata)
    inventory=[f for f in snapshot['FUNCTIONS_INVENTORY'] if f.get('name')==identity()]
    require(len(inventory)==1 and plan.corrected.init.same(inventory[0],before),'TARGET_INVENTORY_DRIFT')
    protected=projection(snapshot)
    return {'request':request,'protected':protected,'status':'LOCAL_NEXT_TARGET_PREFLIGHT_MATCH',
            'sourceReuseAuthorized':False,'buildAuthorized':False,'freshObservationVerified':False,
            'deploymentAuthorized':False,'releaseReady':False}


def verify_before_patch(prepared,immediately_before,payload,source_metadata):
    require(type(prepared) is dict and set(prepared)=={'request','protected','status','sourceReuseAuthorized',
            'buildAuthorized','freshObservationVerified','deploymentAuthorized','releaseReady'},'PREPARED_SCOPE')
    # Revalidate exact request shape and every false authority flag before use.
    require(prepared.get('status')=='LOCAL_NEXT_TARGET_PREFLIGHT_MATCH'
            and all(prepared.get(k) is False for k in ('sourceReuseAuthorized','buildAuthorized',
                'freshObservationVerified','deploymentAuthorized','releaseReady')),'PREPARED_SCOPE')
    require(prepared['request']['target']==NEXT and prepared['request']['body']['name']==identity(),'NEXT_TARGET_ONLY')
    plan.verify_repeated_observation(prepared['request'],immediately_before,payload,source_metadata)
    require(type(prepared['protected']) is dict and all(type(k) is str and type(v) is str
            and len(v)==64 and all(c in '0123456789abcdef' for c in v) for k,v in prepared['protected'].items()),'PROTECTED_SCHEMA')
    return {'status':'LOCAL_NEXT_TARGET_REQUEST_MATCH','requestSha256':flow.plan.digest(prepared['request']['body']),
            'apiCompareAndSwap':False,'freshObservationVerified':False,'buildAuthorized':False}


def verify_final(prepared,snapshot,after,payload,source_metadata):
    require(type(after) is dict,'FINAL_SCHEMA')
    verify_before_patch(prepared,prepared['request']['before'],payload,source_metadata)
    final=projection(snapshot,after=True)
    require(plan.corrected.init.same(prepared['protected'],final),'PROTECTED_DRIFT')
    require(after.get('name')==identity(),'FINAL_TARGET_IDENTITY')
    selected,flags=flow.context.function_record(after,NEXT)
    require(flags['state']=='ACTIVE' and all(flags[k] for k in ('node22','codebase','runtimeIdentity','disabled')),'FINAL_TARGET_STATE')
    records=[f for f in snapshot['FUNCTIONS_INVENTORY'] if f.get('name')==identity()]
    require(len(records)==1 and plan.corrected.init.same(records[0],after),'FINAL_TARGET_INVENTORY')
    return {'status':'LOCAL_NEXT_TARGET_PROTECTED_MATCH','protectedSha256':flow.plan.digest(final),
            'targetSelectedSha256':flow.plan.digest(selected),'sixOtherFunctionsPreserved':True,
            'sourceToImageAttestationVerified':False,'liveEvidenceVerified':False,
            'deploymentAuthorized':False,'nextFunctionAuthorized':False,'releaseReady':False}


def operation(value,expected_name=None):
    # Reuse fixed target/verb/version/done/error/schema rules in a private
    # function namespace. No shared validator globals or API objects change.
    namespace={**flow.__dict__,'plan':types.SimpleNamespace(**{**flow.plan.__dict__,'FUNCTION':identity()})}
    check=types.FunctionType(flow.operation.__code__,namespace,argdefs=flow.operation.__defaults__)
    return check(value,expected_name)


def readback_paths(after,run,completed_operation):
    """Validate nested read identities BEFORE a future collector issues GETs.

No arbitrary URL, cross-project/regional service, short ready-name or alternate
build fallback. Private IAM/serving revision and operation Build linkage required.
"""
    import re
    op=operation(completed_operation)
    require(op['done'] and not op['failed'] and 'build' in op,'COMPLETED_BUILD_REQUIRED')
    require(type(after) is dict and after.get('name')==identity() and type(run) is dict,'READBACK_SCHEMA')
    service=f'projects/{flow.plan.PROJECT}/locations/us-central1/services/{NEXT.lower()}'
    require(flow.plan.resource(after.get('serviceConfig',{}).get('service'),'services')==service
            and flow.plan.resource(run.get('name'),'services')==service,'SERVICE_BINDING')
    build=flow.plan.resource(after.get('buildConfig',{}).get('build'),'builds')
    require(build==op['build'],'OPERATION_BUILD_BINDING')
    revision=run.get('latestReadyRevision')
    # Preserve the returned full path; the pinned project ID and number are
    # the only two accepted representations of this same project. No suffix,
    # arbitrary project-number or short-ready-name fallback.
    revision_parent=r'projects/(?:pal-safety-hub-staging|353920863212)/locations/us-central1/services/'+re.escape(NEXT.lower())
    require(type(revision) is str and re.fullmatch(revision_parent+r'/revisions/'+re.escape(NEXT.lower())+r'-[0-9]{5}-[a-z0-9]+',revision),'READY_REVISION_SCOPE')
    return {'build':('cloudbuild.googleapis.com','/v1/'+build),
            'revision':('run.googleapis.com','/v2/'+revision),
            'privatePolicy':('run.googleapis.com','/v2/'+service+':getIamPolicy?options.requestedPolicyVersion=3')}
