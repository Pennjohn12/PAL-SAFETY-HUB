"""Pure current-state revoke retry contract. No default IO or build authority.

This is an explicit separately approved attempt, never an automatic retry.
Preserve the two successful targets, four untouched targets and all original
authority/source checks; reuse exactly the failed attempt's request body.
"""
import ast
import copy
import hashlib
import os
from pathlib import Path
import types

NEXT='revokeEmployeeLinkV1'
REMOTE=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902/revoke-retry-d81de70')
TARGET_PIN='0aed5a5f3850c647dadef7f5deacff2dbd4e445e268b61a293acc3c5b6c06178'
BODY_PIN='5d6ffb93deef837fe0cd21ea07a9fe99b23a1f3d11419937d2389ee144968fe5'
PROTECTED_PIN='8c08ffbe1185f4a719d52a7dddad8a7b451e3f4de37c093869960427835713aa'
RUN_PIN='34df992d7bfe7da5c4817bbfd82c72acaa236d86dbd6f0d3e191ce1df3b3782a'
POLICY_PIN='23fd961309e47529d6f8600aca83554e23a983fa5443dc1007ed2f8d413ee836'


def require(ok,reason):
    if not ok: raise ValueError(reason)


def baseline():
    path=Path(__file__).with_name('package8-revoke-disabled-contract.py'); raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()=='13521332695920fb5f8d8a0c5255e3e987263b247209feb0537428f8a66457b0','RETRY_DEPENDENCY_PIN')
    m=types.ModuleType('original_revoke_contract'); m.__file__=str(path)
    exec(compile(raw,str(path),'exec'),m.__dict__); return m


def _request(target,before,payload,source_metadata):
    require(type(target) is str and target==NEXT,'RETRY_TARGET_ONLY')
    name='projects/pal-safety-hub-staging/locations/us-central1/functions/'+NEXT
    require(type(before) is dict and before.get('name')==name,'RETRY_IDENTITY')
    require(corrected.digest({k:before.get(k) for k in corrected.SELECTED})==TARGET_PIN,'RETRY_CURRENT_TARGET_DRIFT')
    require(before.get('state')=='ACTIVE' and before.get('environment')=='GEN_2','RETRY_CURRENT_STATE')
    require(type(source_metadata) is dict and corrected.init.same(source_metadata,dict(SOURCE_METADATA)),'EXACT_MANAGED_METADATA')
    content=corrected.content(payload)
    desired=corrected.init.desired_service(target,corrected.CONFIG)
    service=before.get('serviceConfig'); labels=before.get('labels')
    require(type(service) is dict and all(corrected.init.same(service.get(k,0 if k=='minInstanceCount' else None),v)
            for k,v in desired.items()),'RETRY_DISABLED_SERVICE_DRIFT')
    # This is already initialized: the historical initializer intentionally
    # requires a missing field and must not be used for a same-config retry.
    require(set(service)<=set(desired)|corrected.init.OUTPUT_FIELDS|{'secretEnvironmentVariables','secretVolumes'},'RETRY_SERVICE_SCHEMA')
    require(all(k not in service or corrected.init.same(service[k],[]) for k in ('secretEnvironmentVariables','secretVolumes')),'RETRY_SECRETS')
    require('eventTrigger' not in before or corrected.init.same(before['eventTrigger'],{}),'RETRY_TRIGGER')
    require(type(labels) is dict and labels.get('firebase-functions-codebase')=='employee-link-v1'
            and labels.get('deployment-callable')=='true','RETRY_CODEBASE')
    body={'name':name,'buildConfig':{'source':{'storageSource':dict(SOURCE)},
          'serviceAccount':corrected.init.contract.WORKER,'dockerRepository':corrected.init.contract.REPOSITORY},
          'serviceConfig':desired,'labels':{**labels,corrected.init.contract.HASH_LABEL:content['cliEndpointHash']}}
    require(corrected.digest(body)==BODY_PIN,'RETRY_EXACT_BODY_DRIFT')
    return {'status':'LOCAL_REMAINING_DISABLED_REQUEST_PREPARED','target':target,'before':copy.deepcopy(before),
            'beforeSelectedSha256':TARGET_PIN,'body':body,'mask':','.join(corrected.init.MASK),
            'initializedFields':[],'reviewedZipSha256':corrected.ZIP_SHA,
            'candidateSourceMetadataSha256':corrected.digest(source_metadata),
            'sourceReuseAuthorized':False,'sourceIntegrityVerified':False,'builderEffectiveAccessVerified':False,
            'freshObservationVerified':False,'apiCompareAndSwap':False,'buildAuthorized':False,
            'deploymentAuthorized':False,'nextFunctionAuthorized':False,'package8Complete':False,'releaseReady':False}


def integration():
    base=baseline(); old=base.integration()
    plan=types.ModuleType('exact_current_state_retry_plan'); plan.__dict__.update(old.plan.__dict__)
    plan.__dict__.update(NEXT=NEXT,TARGET_PIN=TARGET_PIN,BODY_PIN=BODY_PIN)
    plan.prepare_request=types.FunctionType(_request.__code__,plan.__dict__,'prepare_request')
    original=old.plan.verify_repeated_observation
    plan.verify_repeated_observation=types.FunctionType(original.__code__,plan.__dict__,original.__name__,original.__defaults__)
    result=types.ModuleType('current_state_revoke_retry'); result.__dict__.update(old.__dict__)
    result.plan=plan
    for name in ('authority_projection','prepare','verify_before_patch','verify_final','operation','readback_paths'):
        fn=getattr(old,name)
        result.__dict__[name]=types.FunctionType(fn.__code__,result.__dict__,name,fn.__defaults__,fn.__closure__)
    # The failed Run service already exists before this separate attempt.
    # Original after projection protects every sibling/authority, excludes only
    # revoke. Add the exact current target and protected pins before PATCH.
    def projection(snapshot,after=False):
        require(type(after) is bool,'RETRY_PROJECTION_PHASE')
        value=old.projection(snapshot,after=True)
        require(old.flow.plan.digest(value)==PROTECTED_PIN,'RETRY_PROTECTED_DRIFT')
        if not after:
            records=[r for r in snapshot['FUNCTIONS_INVENTORY'] if r.get('name')==old.identity()]
            require(len(records)==1 and old.plan.corrected.digest({k:records[0].get(k) for k in old.plan.corrected.SELECTED})==TARGET_PIN,
                    'RETRY_CURRENT_TARGET_DRIFT')
        return value
    result.projection=projection
    return result


def postcheck(contract):
    base=baseline(); checker=base.postcheck(contract)
    path=Path(__file__).with_name('package8-next-disabled-postcheck.py'); raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()=='357eb6210e428e8bc85bc7ea2da03d2a60d2200f2810fe91f3cb2bba3023561f','RETRY_POSTCHECK_PIN')
    tree=ast.parse(raw)
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='verify']
    require(len(nodes)==1,'RETRY_POSTCHECK_PIN')
    states=[n for n in ast.walk(nodes[0]) if isinstance(n,ast.Compare)
        and ast.unparse(n)=="prior.get('state') in ('FAILED', 'UNKNOWN')"]
    schemas=[n for n in ast.walk(nodes[0]) if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call)
        and isinstance(n.value.func,ast.Name) and n.value.func.id=='require' and len(n.value.args)==2
        and isinstance(n.value.args[1],ast.Constant) and n.value.args[1].value=='NEXT_NATIVE_RESULTS_SCHEMA']
    require(len(states)==len(schemas)==1,'RETRY_POSTCHECK_PIN')
    states[0].ops=[ast.Eq()]; states[0].comparators=[ast.Constant('ACTIVE')]
    # Retain the already reviewed nested native build-results schema correction.
    schemas[0].value=ast.Call(func=ast.Name(id='native_results',ctx=ast.Load()),
        args=[ast.Name(id='results',ctx=ast.Load())],keywords=[])
    exec(compile(ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[])),str(path),'exec'),checker.__dict__)
    return checker


def sequence(contract):
    base=baseline()
    old=base.pinned('package8-next-disabled-flow.py','9a2a04b21ef89fc809cd40dfd4d9153d24331491372d5dffe21d673bb8b455eb')
    # Two new mandatory preflight GETs fit the unchanged total HTTP budget by
    # reducing the maximum operation polls from40 to38, never adding a retry.
    namespace={**old.__dict__,'integration':contract,'postcheck':postcheck(contract),'MAX_POLLS':38}
    methods={name:types.FunctionType(getattr(old.Once,name).__code__,namespace,name,
        getattr(old.Once,name).__defaults__) for name in ('__init__','run')}
    return type('ExplicitRevokeRetryOnce',(),methods)


def guarded_adapter(original):
    class Adapter(original):
        def save(self,name,value):
            if name not in {'retry-preflight-run.json','retry-preflight-policy.json'}:
                return super().save(name,value)
            require(self.snapshots==1 and self.target_reads==1 and self.patch_attempts==0,'RETRY_PREFLIGHT_ORDER')
            self.base.directory(self.retry_root)
            raw=self.p.canonical(value)+b'\n'; require(len(raw)<=2097152,'RETRY_PREFLIGHT_CAP')
            fd=os.open(self.retry_root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as f:
                require(f.write(raw)==len(raw),'RETRY_PREFLIGHT_SAVE'); f.flush(); os.fsync(f.fileno())

        def snapshot(self):
            value=super().snapshot()
            if self.snapshots==1:
                require(self.target_reads==1 and self.patch_attempts==0 and self.i.NEXT==NEXT,'RETRY_PREFLIGHT_ORDER')
                self.retry_root=REMOTE
                service='projects/pal-safety-hub-staging/locations/us-central1/services/revokeemployeelinkv1'
                self.routes['privatePolicy']=('run.googleapis.com','/v2/'+service+':getIamPolicy?options.requestedPolicyVersion=3')
                run=self._exchange('run'); self.save('retry-preflight-run.json',run)
                policy=self._exchange('privatePolicy'); self.save('retry-preflight-policy.json',policy)
                require(hashlib.sha256(self.p.canonical(run)+b'\n').hexdigest()==RUN_PIN,'RETRY_FAILED_RUN_DRIFT')
                require(hashlib.sha256(self.p.canonical(policy)+b'\n').hexdigest()==POLICY_PIN,'RETRY_PRIVATE_POLICY_DRIFT')
            return value
    return Adapter


def runtime():
    base=baseline(); contract=integration()
    flow,adapter=base.runtime()
    flow.integration=contract; flow.Once=sequence(contract)
    adapter.EVIDENCE=REMOTE
    adapter.Adapter=guarded_adapter(adapter.Adapter)
    return flow,adapter
