"""Fifth target, hash-bound saved fourth evidence and fresh preservation.

No main/default transport. Saved files are inspected only by a future approved
capsule before credentials. No separate saved-export run is needed.
"""
import copy
import hashlib
import http.client
from pathlib import Path
import ssl
import types

NEXT='resumeMyEmployeeLinkOperationV1'
FOURTH='relinkEmployeeIdentityV1'
PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
SAVED=PARENT/'next-disabled-relink-ee38438'
REMOTE=PARENT/'next-disabled-resume-9f215b3-r02'
FOURTH_PIN='3b347d2641b3a28afc85486529e28f7a8196674b51a7f0b27901bf3dc03268b5'
TARGET_PIN='4c778d701d98df0dd416671e2b87d487ac9ff81cace6055ca1bc58edad074fdf'
RECEIPT_SHA='51afd6d87442a5f065272a9f025bdb09d4c395c9919738942e8c9870b6e61a63'
OBSERVATION_SHA='e37535664f0a4d1e055e4168a12804c3b60cf0d7d1f69930c89823ddc0418fe0'
CAP=2097152

def require(ok,reason):
    if not ok: raise ValueError(reason)

def pinned(name,sha):
    path=Path(__file__).with_name(name); raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==sha,'RESUME_DEPENDENCY_PIN')
    m=types.ModuleType(name); m.__file__=str(path)
    exec(compile(raw,str(path),'exec'),m.__dict__); return m

def predecessor():
    return pinned('package8-relink-bound-contract.py','afded4439b5ae5aefb528d080a19924314266ffd5582395526a541c4b4296955')

def private_policy(value):
    # Match the already reviewed provider verifier's empty-policy semantics.
    # An omitted repeated bindings field is empty, not an authority grant.
    # Retain the original object: fresh preservation still compares every byte
    # represented by its canonical JSON, including etag/version/audit metadata.
    require(type(value) is dict and set(value)<={'version','etag','bindings','auditConfigs'}
        and value.get('bindings',[])==[],'RESUME_SAVED_POLICY')

def prior():
    c=pinned('package8-next-preservation-read.py','1f28774b16aa6515358e5d71239ef44b95475acfada6c5ac636834025ed520cd')
    for p in (PARENT,SAVED): c.directory(p)
    def hashed(name,sha,cap):
        raw=c.read(SAVED/name,cap=cap)
        require(hashlib.sha256(raw).hexdigest()==sha,'RESUME_SAVED_HASH')
        return c.parse(raw)
    receipt=hashed('receipt.json',RECEIPT_SHA,CAP)
    observed=hashed('readback-observations.json',OBSERVATION_SHA,12*CAP)
    old=predecessor().integration(); same=old.plan.corrected.init.same
    require(receipt.get('status')=='LOCAL_NEXT_DISABLED_FLOW_MATCH' and receipt.get('function')==old.identity()
        and receipt.get('patchAttempts')==1 and receipt.get('retryAllowed') is False
        and receipt.get('package8Complete') is False and receipt.get('releaseReady') is False,'RESUME_SAVED_RECEIPT')
    require(type(observed) is dict and set(observed)=={'completedOperation','observedAt','values','capturedBeforePostcheck'}
        and observed['capturedBeforePostcheck'] is True,'RESUME_SAVED_SCHEMA')
    values=observed['values']
    require(type(values) is dict and set(values)=={'after','run','policy','build','revision','managed_metadata'},'RESUME_SAVED_SCHEMA')
    selected,flags=old.flow.context.function_record(values['after'],FOURTH)
    require(old.flow.plan.digest(selected)==FOURTH_PIN==receipt['preservation'].get('targetSelectedSha256')
        and receipt['preservation'].get('sixOtherFunctionsPreserved') is True
        and receipt['checks'].get('status')=='LOCAL_NEXT_TARGET_PROVIDER_LINKS_MATCH'
        and flags['state']=='ACTIVE' and all(flags[k] for k in ('node22','codebase','runtimeIdentity','disabled')),'RESUME_FOURTH_BINDING')
    op=old.operation(observed['completedOperation'],receipt.get('operation'))
    require(op['done'] and not op['failed'] and 'build' in op,'RESUME_SAVED_OPERATION')
    old.readback_paths(values['after'],values['run'],observed['completedOperation'])
    private_policy(values['policy'])
    # No unpinned inventory component becomes authority: only this exact old
    # target record is consumed, and all of its request inputs are hash-bound
    # by the original pre-existing Function selected pin.
    inventory=c.parse(c.read(SAVED/'cli-024.json'))
    require(type(inventory) is list,'RESUME_SAVED_INVENTORY')
    name='projects/pal-safety-hub-staging/locations/us-central1/functions/'+NEXT
    found=[r for r in inventory if type(r) is dict and r.get('name')==name]
    require(len(found)==1,'RESUME_SAVED_TARGET')
    require(old.flow.plan.digest({k:found[0].get(k) for k in old.plan.corrected.SELECTED})==TARGET_PIN,'RESUME_SAVED_TARGET')
    return copy.deepcopy({'before':found[0],'run':values['run'],'policy':values['policy']})

def integration():
    saved=prior(); previous=predecessor(); previous_integration=previous.integration()
    base=previous.baseline().baseline()
    generic=base.integration(); generic.NEXT=NEXT
    generic.COMPLETED_PINS={**previous_integration.COMPLETED_PINS,FOURTH:FOURTH_PIN}
    generic.SAVED_FOURTH=saved
    plan=types.ModuleType('resume_pinned_request_plan'); plan.__dict__.update(generic.plan.__dict__)
    original=generic.plan.prepare_request
    def request(target,before,payload,source_metadata):
        require(target==NEXT,'RESUME_TARGET_ONLY')
        require(all(plan.corrected.init.same(before.get(k),saved['before'].get(k)) for k in plan.corrected.SELECTED),
            'RESUME_REQUEST_INPUT_DRIFT')
        value=original(target,before,payload,source_metadata)
        require(value['beforeSelectedSha256']==TARGET_PIN,'RESUME_TARGET_PIN')
        # Every body input is either in the exact selected before pin above or
        # the unchanged pinned source/config/builder/code/mask. The whole body
        # is regenerated and structurally checked on the immediate reread;
        # no caller-supplied body or opaque self-observed hash is accepted.
        return value
    plan.prepare_request=request
    f=generic.plan.verify_repeated_observation
    plan.verify_repeated_observation=types.FunctionType(f.__code__,plan.__dict__,f.__name__,f.__defaults__)
    result=types.ModuleType('resume_disabled_integration'); result.__dict__.update(generic.__dict__); result.plan=plan
    for name in ('authority_projection','prepare','verify_before_patch','verify_final','operation','readback_paths'):
        f=getattr(generic,name)
        result.__dict__[name]=types.FunctionType(f.__code__,result.__dict__,name,f.__defaults__,f.__closure__)
    def projection(snapshot,after=False):
        if not after:
            # Reuse the exact independently frozen prior residual baseline,
            # including all earlier Run services and all still-untouched targets.
            previous_integration.projection(snapshot,after=True)
        return generic.projection(snapshot,after)
    result.projection=projection
    return result

def postcheck(contract):
    require(contract.NEXT==NEXT,'RESUME_TARGET_ONLY')
    original=predecessor().baseline().baseline().postcheck
    return types.FunctionType(original.__code__,{**original.__globals__,'NEXT':NEXT},original.__name__,original.__defaults__)(contract)

def sequence(contract):
    old=pinned('package8-next-disabled-flow.py','9a2a04b21ef89fc809cd40dfd4d9153d24331491372d5dffe21d673bb8b455eb')
    # Four additional read-only preservation GETs fit the original HTTP cap
    # by reducing40 operation polls to36. Never add a retry or extra PATCH.
    namespace={**old.__dict__,'integration':contract,'postcheck':postcheck(contract),'MAX_POLLS':36}
    methods={name:types.FunctionType(getattr(old.Once,name).__code__,namespace,name,
        getattr(old.Once,name).__defaults__) for name in ('__init__','run')}
    return type('ResumeOnce',(),methods)

def preserved_adapter(original):
    class Preserved(original):
        def preserve_fourth(self):
            require(self.claimed and self.token is not None and self.snapshots in (1,2),'RESUME_PRESERVATION_ORDER')
            require((self.snapshots==1 and self.target_reads==1) or (self.snapshots==2 and self.collected),'RESUME_PRESERVATION_ORDER')
            service='/v2/projects/pal-safety-hub-staging/locations/us-central1/services/relinkemployeeidentityv1'
            for label,path,key in (('preserveFourthRun',service,'run'),
                ('preserveFourthPolicy',service+':getIamPolicy?options.requestedPolicyVersion=3','policy')):
                self.budget(); require(self.http<56,'RESUME_HTTP_BUDGET'); self.http+=1
                self.last_route=label; self.last_http_status=None
                conn=http.client.HTTPSConnection('run.googleapis.com',timeout=30,context=ssl.create_default_context())
                try:
                    conn.request('GET',path,headers={'Authorization':'Bearer '+self.token,'Accept-Encoding':'identity'})
                    response=conn.getresponse()
                    if type(response.status) is int and 100<=response.status<=599: self.last_http_status=response.status
                    require(response.status==200 and response.getheader('Content-Encoding','identity')=='identity','RESUME_PRESERVATION_HTTP')
                    raw=response.read(CAP+1); require(len(raw)<=CAP,'RESUME_PRESERVATION_CAP')
                    value=self.upload.parse(raw); self.retain(f'http-{self.http:03}.json',value)
                    require(self.i.plan.corrected.init.same(value,self.i.SAVED_FOURTH[key]),'RESUME_FOURTH_RESOURCE_DRIFT')
                finally: conn.close()

        def snapshot(self):
            value=super().snapshot(); self.preserve_fourth(); return value
    return Preserved

def runtime():
    contract=integration(); previous=predecessor()
    base=previous.baseline().baseline()
    flow=types.ModuleType('resume_disabled_flow'); flow.integration=contract; flow.Once=sequence(contract)
    old=base.pinned('package8-next-disabled-cloud-adapter.py','b70ee1e5c46372181c3943fbbf3dd98b67b3472a435679a13aca191e58836f04')
    adapter=types.ModuleType('resume_disabled_adapter'); adapter.__dict__.update(old.__dict__); adapter.EVIDENCE=REMOTE
    methods={name:types.FunctionType(f.__code__,adapter.__dict__,name,f.__defaults__,f.__closure__)
        for name,f in vars(old.Adapter).items() if type(f) is types.FunctionType}
    retention=types.FunctionType(previous.retained_adapter.__code__,{**previous.retained_adapter.__globals__,'REMOTE':REMOTE},
        previous.retained_adapter.__name__,previous.retained_adapter.__defaults__)
    adapter.Adapter=preserved_adapter(retention(type('ResumeAdapter',(),methods)))
    return flow,adapter
