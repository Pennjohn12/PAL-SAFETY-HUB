"""Offline saved-evidence successor. No credential, command or API transport.

Only the pinned native-results schema predicate is replaced. The old capsule,
failed attempt, observations and all other verifier predicates are preserved.
"""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
CAPSULE=PARENT/'next-disabled-approve-5e40012-v2'
DIAG=PARENT/'next-disabled-approve-diagnosis-2d1ce3e'
ROOT=PARENT/'next-disabled-approve-results-recheck-5444f0d-v2'
PROJECT='pal-safety-hub-staging'
TARGET='projects/pal-safety-hub-staging/locations/us-central1/functions/approveEmployeeLinkV1'
CAP=2097152
OLD_POSTCHECK_SHA='357eb6210e428e8bc85bc7ea2da03d2a60d2200f2810fe91f3cb2bba3023561f'

def require(ok,reason='SAVED_RECHECK_FAILED'):
    if not ok: raise ValueError(reason)

def native_results(value):
    """Google Results.buildStepResults -> BuildStepResults.results string map.

    Reference: Cloud Build v1 projects.builds#Results and #BuildStepResults.
    No image/artifact evidence is invented from these opaque string results.
    """
    reason='NEXT_NATIVE_RESULTS_SCHEMA'
    require(type(value) is dict and set(value)=={'buildStepImages','buildStepOutputs','buildStepResults'},reason)
    require(type(value['buildStepImages']) is list and 1<=len(value['buildStepImages'])<=128
            and all(type(v) is str and len(v)<=4096 for v in value['buildStepImages']),reason)
    require(type(value['buildStepOutputs']) is list and len(value['buildStepOutputs'])<=128
            and all(type(v) is str and len(v)<=1048576 for v in value['buildStepOutputs']),reason)
    steps=value['buildStepResults']
    require(type(steps) is dict and len(steps)<=128,reason)
    for key,step in steps.items():
        require(type(key) is str and 0<len(key)<=128 and type(step) is dict and set(step)<={'results'},reason)
        # Protobuf JSON may omit an empty results map; no nonempty data inferred.
        results=step.get('results',{})
        require(type(results) is dict and len(results)<=128
                and all(type(k) is str and 0<len(k)<=128 and type(v) is str and len(v)<=1048576
                        for k,v in results.items()),reason)
    total=0
    for part in json.JSONEncoder(sort_keys=True,separators=(',',':'),allow_nan=False).iterencode(value):
        total+=len(part.encode('ascii')); require(total<=CAP,reason)

def corrected_verifier(raw,path):
    require(hashlib.sha256(raw).hexdigest()==OLD_POSTCHECK_SHA,'SAVED_POSTCHECK_PIN')
    tree=ast.parse(raw); found=[]
    for node in ast.walk(tree):
        if isinstance(node,ast.Expr) and isinstance(node.value,ast.Call):
            call=node.value
            if isinstance(call.func,ast.Name) and call.func.id=='require' and len(call.args)==2 \
                    and isinstance(call.args[1],ast.Constant) and call.args[1].value=='NEXT_NATIVE_RESULTS_SCHEMA':
                found.append(node)
    require(len(found)==1,'SAVED_POSTCHECK_PIN')
    found[0].value=ast.Call(func=ast.Name(id='native_results',ctx=ast.Load()),
                          args=[ast.Name(id='results',ctx=ast.Load())],keywords=[])
    module=types.ModuleType('saved_next_results_successor'); module.__file__=str(path)
    module.native_results=native_results
    exec(compile(ast.fix_missing_locations(tree),str(path),'exec'),module.__dict__)
    return module

def pure_helpers(raw):
    require((len(raw),hashlib.sha256(raw).hexdigest())==
            (14345,'d7e8bd20b38e27e036d38541d40a791c01cfb8e6b4e5230c9180d0b39602e7f5'))
    helpers=types.ModuleType('saved_pure_helpers')
    helpers.__dict__.update(require=require,PROJECT=PROJECT,TARGET=TARGET,re=re,ast=ast)
    selected=[n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef)
              and n.name in {'carrier','reasons','classify'}]
    require({n.name for n in selected}=={'carrier','reasons','classify'})
    exec(compile(ast.fix_missing_locations(ast.Module(body=selected,type_ignores=[])),
                 '<pinned-pure-helpers>','exec'),helpers.__dict__)
    return helpers

def directory(path):
    s=path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISDIR(s.st_mode)
            and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)

def read(path,pin=None,cap=CAP):
    require(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid()
                and stat.S_IMODE(a.st_mode)==0o600 and 0<a.st_size<=cap)
        with os.fdopen(fd,'rb',closefd=False) as stream: raw=stream.read(cap+1)
        b=os.fstat(fd)
        require(len(raw)==a.st_size and all(getattr(a,k)==getattr(b,k)
                for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        if pin is not None: require((len(raw),hashlib.sha256(raw).hexdigest())==tuple(pin))
        return raw
    finally: os.close(fd)

def parse(raw):
    def pairs(items):
        require(len(items)==len(dict(items))); return dict(items)
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:require(False))

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')

def save(name,value):
    require(name in {'attempt.claim','result.json'})
    directory(ROOT); raw=canonical(value)+b'\n'; require(len(raw)<=CAP)
    fd=os.open(ROOT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:
        require(stream.write(raw)==len(raw)); stream.flush(); os.fsync(stream.fileno())

def main():
    status='STOP'; reason='SAVED_RECHECK_FAILED'; stage='LOCAL'
    try:
        for path in (PARENT,CAPSULE,DIAG,ROOT): directory(path)
        require(Path(__file__)==ROOT/'recheck.py' and len(sys.argv)==3 and sys.argv[1]=='--sha256'
                and re.fullmatch('[0-9a-f]{64}',sys.argv[2]))
        read(ROOT/'recheck.py',((ROOT/'recheck.py').lstat().st_size,sys.argv[2]))
        require({p.name for p in ROOT.iterdir()}=={'recheck.py'})
        stage='ASSET_LOAD'
        expected=parse(read(CAPSULE/'dependencies.json',(2871,'ffc6d2208c2f7b34f10cd5aa352e1c1542e8fd8f0b6527baaae8efeaf9e23b3e')))
        require(type(expected) is dict and len(expected)==24
                and all(type(n) is str and n and '\\' not in n and ':' not in n
                        and all(p not in ('','.','..') for p in n.split('/')) for n in expected))
        raw={name:read(CAPSULE/name,pin) for name,pin in expected.items()}
        # Select only already-pinned pure helpers; never import a network adapter.
        helper_raw=read(DIAG/'diagnostic.py',(14345,'d7e8bd20b38e27e036d38541d40a791c01cfb8e6b4e5230c9180d0b39602e7f5'))
        helpers=pure_helpers(helper_raw)
        stage='MODULE_LOAD'
        postcheck=corrected_verifier(raw['tools/package8-next-disabled-postcheck.py'],CAPSULE/'tools/package8-next-disabled-postcheck.py')
        integration=postcheck.pinned('package8-next-disabled-integration.py',postcheck.INTEGRATION_SHA)
        provider=postcheck.pinned('package8-provider-metadata-verifier.py','2fbab074c7854e897da6cea6cf1981221e6dc4d99560fa4a21cbe3ed0291c88d')
        known=helpers.reasons(raw)|set(provider.SAFE_REASONS)|{'NEXT_NATIVE_RESULTS_SCHEMA'}
        payload=read(PARENT/'readonly-managed-source-bytes-6dcf5a2-source.zip',
            (154004,'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6'))
        receipt=parse(read(PARENT/'readonly-managed-source-bytes-6dcf5a2-result.json',
            (853,'a86d6dd74206c4f6765c95cc6bee30df64af11bf43740f8de08da5d468d84453')))
        stage='INPUTS'
        pins=parse(read(DIAG/'input-pins.json')); require(type(pins) is dict and len(pins)==4)
        require({'preflight.json','patch-attempt.json','failure.json'}<=set(pins)
                and all(n in {'preflight.json','patch-attempt.json','failure.json'} or re.fullmatch(r'operation-[0-9]{3}\.json',n) for n in pins))
        saved={name:parse(read(CAPSULE/name,pin)) for name,pin in pins.items()}
        prepared=saved['preflight.json']; attempt=saved['patch-attempt.json']; failed=saved['failure.json']
        require(failed.get('phase')=='POSTCHECK' and failed.get('patchAttempts')==1
                and type(failed.get('polls')) is int and 0<=failed['polls']<=40)
        op=saved['operation-'+str(failed['polls']).zfill(3)+'.json']
        require(failed.get('operation')==op.get('name') and attempt.get('function')==TARGET
                and attempt.get('bodySha256')==hashlib.sha256(canonical(prepared['request']['body'])).hexdigest())
        previous=parse(read(DIAG/'result.json'))
        require(previous.get('status')=='CHECK_FAILED' and previous.get('reason')=='NEXT_NATIVE_RESULTS_SCHEMA'
                and previous.get('cli')==4 and previous.get('http')==6 and previous.get('releaseReady') is False)
        observation_raw=read(DIAG/'observations.json',cap=6*CAP)
        observations=parse(observation_raw)
        require(type(observations) is dict and set(observations)=={'observedAt','values','operationCarrierReconstructedFromSavedProjection','failureTimeObservations'}
                and observations['operationCarrierReconstructedFromSavedProjection'] is True
                and observations['failureTimeObservations'] is False
                and type(observations['values']) is dict and set(observations['values'])=={'after','run','policy','build','revision','managed_metadata'})
        stage='CARRIER'
        raw_operation=helpers.carrier(op); metadata=dict(integration.plan.SOURCE_METADATA)
        save('attempt.claim',{'savedEvidenceOnly':True,'attemptConsumed':True,'target':TARGET,
            'observationsSha256':hashlib.sha256(observation_raw).hexdigest(),'inputPinsSha256':hashlib.sha256(canonical(pins)).hexdigest()})
        stage='POSTCHECK'
        try:
            result=postcheck.verify(prepared,payload,metadata,receipt,raw_operation,
                started=attempt['started'],completed=observations['observedAt'],**observations['values'])
        except Exception as error:
            reason,stage=helpers.classify(error,known); status='CHECK_FAILED'
        else:
            require(result.get('releaseReady') is False and result.get('reviewedIndependentImagePinMatched') is False)
            status='MATCH_NOT_ACCEPTANCE'; reason='SAVED_PROVIDER_CHECKS_MATCH'
        save('result.json',{'status':status,'reason':reason,'stage':stage,'savedEvidenceOnly':True,
            'observationSha256':hashlib.sha256(observation_raw).hexdigest(),
            'credentialsUsed':False,'apiRequests':0,'operationCarrierReconstructed':True,
            'failureTimeObservation':False,'finalPreservationVerified':False,'releaseReady':False})
    except Exception:
        status='STOP'; reason='SAVED_RECHECK_FAILED'
    print('P8_NEXT_SAVED_RECHECK_RESULT|'+status)
    print('P8_NEXT_SAVED_RECHECK_REASON|'+reason)
    print('P8_NEXT_SAVED_RECHECK_STAGE|'+stage)
    print('P8_NEXT_SAVED_RECHECK_BOUNDARY credentials=False api=0 build=False retry=False release=False')
    return 0 if status in {'CHECK_FAILED','MATCH_NOT_ACCEPTANCE'} else 1

if __name__=='__main__': raise SystemExit(main())
