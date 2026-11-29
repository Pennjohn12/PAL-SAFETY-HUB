"""One approval-gated selected-preservation collection. GET/read-only CLI only."""
import ast
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import time
import types
from urllib.parse import quote

PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
CAPSULE=PARENT/'next-disabled-approve-5e40012-v2'
DIAG=PARENT/'next-disabled-approve-diagnosis-2d1ce3e'
RECHECK=PARENT/'next-disabled-approve-results-recheck-5444f0d-v2'
ROOT=PARENT/'next-disabled-approve-preservation-d312cb0'
PROJECT='pal-safety-hub-staging'
ACCOUNT='jvpanettiere@gmail.com'
GCLOUD='/usr/lib/google-cloud-sdk/bin/gcloud'
CAP=2097152

def require(ok):
    if not ok: raise ValueError('PRESERVATION_CHECK_FAILED')

def canonical(value): return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')

def parse(raw):
    def pairs(items):
        require(len(items)==len(dict(items))); return dict(items)
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:require(False))

def directory(path):
    s=path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISDIR(s.st_mode)
            and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)

def read(path,pin=None,cap=CAP):
    require(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid() and stat.S_IMODE(a.st_mode)==0o600 and 0<a.st_size<=cap)
        with os.fdopen(fd,'rb',closefd=False) as stream: raw=stream.read(cap+1)
        b=os.fstat(fd)
        require(len(raw)==a.st_size and all(getattr(a,k)==getattr(b,k)
                for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        if pin is not None: require((len(raw),hashlib.sha256(raw).hexdigest())==tuple(pin))
        return raw
    finally: os.close(fd)

def save(name,value):
    allowed={'attempt.claim','input-pins.json','result.json'}|{f'command-{n:02}.json' for n in range(5,19)}|{f'metadata-{n:02}.json' for n in range(1,8)}
    require(name in allowed); directory(ROOT); raw=canonical(value)+b'\n'; require(len(raw)<=6*CAP)
    fd=os.open(ROOT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:
        require(stream.write(raw)==len(raw)); stream.flush(); os.fsync(stream.fileno())

def definitions(raw,name,path):
    module=types.ModuleType(name); module.__file__=str(path)
    exec(compile(raw,str(path),'exec'),module.__dict__); return module

def method(raw,pin,class_name,name):
    require((len(raw),hashlib.sha256(raw).hexdigest())==pin)
    classes=[n for n in ast.parse(raw).body if isinstance(n,ast.ClassDef) and n.name==class_name]
    require(len(classes)==1)
    nodes=[n for n in classes[0].body if isinstance(n,ast.FunctionDef) and n.name==name]
    require(len(nodes)==1)
    namespace=dict(PROJECT=PROJECT,ACCOUNT=ACCOUNT,GCLOUD=GCLOUD,CAP=CAP,require=require,re=re)
    exec(compile(ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[])),'<pinned-read-only-method>','exec'),namespace)
    return namespace[name]

class Collector:
    def __init__(self,integration,backend,session_method,snapshot_method):
        self.i=integration; self.historical=integration.flow; self.p=integration.flow.plan
        self.context=integration.flow.context; self.backend=backend
        self.upload=types.SimpleNamespace(parse=parse)
        self.transport=types.SimpleNamespace(command=self.dispatch)
        self.session=types.MethodType(session_method,self); self.snapshot=types.MethodType(snapshot_method,self)
        self.cli=0; self.http=0; self.dispatched=0; self.queue=[]; self.pending=None
        self.target_reads=0; self.snapshots=0; self.collected=False; self.token=None
        self.last='LOCAL'; self.phase='SESSION'; self.code=None; self.started=time.monotonic()
        source=integration.plan.SOURCE; service='projects/'+PROJECT+'/locations/us-central1/services/'+integration.NEXT.lower()
        function=('cloudfunctions.googleapis.com','/v2/'+integration.identity())
        self.routes={'TARGET_BEFORE':function,'TARGET_AFTER':function,
            'RUN':('run.googleapis.com','/v2/'+service),
            'POLICY':('run.googleapis.com','/v2/'+service+':getIamPolicy?options.requestedPolicyVersion=3'),
            'SOURCE':('storage.googleapis.com','/storage/v1/b/'+source['bucket']+'/o/'+quote(source['object'],safe='')
                      +'?generation='+source['generation']+'&fields=bucket,name,generation,size,md5Hash,contentType')}
        for key in ('upload','managed'):
            self.routes[key+'Iam']=('storage.googleapis.com','/storage/v1/b/'+self.historical.grants.TARGETS[key][0]
                                   +'/iam?optionsRequestedPolicyVersion=3')

    def budget(self): require(0<=time.monotonic()-self.started<1200)

    def dispatch(self,args,cap):
        self.budget(); require(0<cap<=CAP and self.dispatched<18 and self.cli==self.dispatched+1)
        fixed=[['auth','list','--filter=status:ACTIVE','--format=value(account)','--project='+PROJECT],
            ['config','list','--project='+PROJECT,'--account='+ACCOUNT,'--format=json'],
            ['projects','describe',PROJECT,'--project='+PROJECT,'--account='+ACCOUNT,'--format=json(projectId,projectNumber,lifecycleState)'],
            ['auth','print-access-token','--account='+ACCOUNT,'--project='+PROJECT]]
        require(args==([GCLOUD,*fixed[self.dispatched]] if self.dispatched<4 else self.pending))
        self.dispatched+=1
        return self.backend.command(args,cap)

    def _command(self,args,cap=CAP):
        self.budget(); require(self.token is not None and self.queue and args==self.queue[0] and self.cli<18)
        self.queue.pop(0); self.cli+=1; self.last='SNAPSHOT'; self.pending=[GCLOUD,*args]
        try: return self.transport.command(self.pending,cap)
        finally: self.pending=None

    def _read(self,args,fields=None):
        value=parse(self._command([*args,'--project='+PROJECT,'--account='+ACCOUNT,
            '--format='+('json('+fields+')' if fields else 'json')]))
        save(f'command-{self.cli:02}.json',value); return value

    def _exchange(self,label):
        self.budget(); require(self.token is not None and self.cli>=4 and self.http<7)
        require(label==('TARGET_BEFORE','uploadIam','managedIam','SOURCE','RUN','POLICY','TARGET_AFTER')[self.http])
        host,path=self.routes[label]; self.http+=1; self.last=label; self.code=None
        connection=http.client.HTTPSConnection(host,timeout=30,context=ssl.create_default_context())
        try:
            connection.request('GET',path,headers={'Authorization':'Bearer '+self.token,'Accept-Encoding':'identity'})
            response=connection.getresponse()
            if type(response.status) is int and 100<=response.status<=599: self.code=response.status
            require(response.status==200 and response.getheader('Content-Encoding','identity')=='identity')
            raw=response.read(CAP+1); require(len(raw)<=CAP)
            value=parse(raw); save(f'metadata-{self.http:02}.json',value); return value
        finally: connection.close()

def collect(io,closure,prepared,observation_raw,recheck_result,payload):
    # Claim and all local saved-evidence gates belong to main before session.
    io.session()
    io.phase='TARGET_BEFORE'
    before=io._exchange('TARGET_BEFORE'); io.target_reads=1
    saved=closure.parse(observation_raw)['values']
    require(io.i.plan.corrected.init.same(before,saved['after']))
    io.phase='SNAPSHOT'; snapshot=io.snapshot()
    io.phase='SOURCE'; source=io._exchange('SOURCE')
    io.phase='RUN'; run=io._exchange('RUN')
    io.phase='POLICY'; policy=io._exchange('POLICY')
    io.phase='TARGET_AFTER'; after=io._exchange('TARGET_AFTER')
    require(io.cli==18 and io.dispatched==18 and io.http==7 and not io.queue)
    io.phase='CLOSURE'
    return closure.verify(prepared,observation_raw,recheck_result,snapshot,before,after,run,policy,payload,source)

def main():
    io=None; stage='LOCAL'; status='STOP'
    try:
        for path in (PARENT,CAPSULE,DIAG,RECHECK,ROOT): directory(path)
        require(Path(__file__)==ROOT/'runner.py' and len(sys.argv)==3 and sys.argv[1]=='--sha256'
                and re.fullmatch('[0-9a-f]{64}',sys.argv[2]))
        read(ROOT/'runner.py',((ROOT/'runner.py').lstat().st_size,sys.argv[2]))
        require({p.name for p in ROOT.iterdir()}=={'runner.py','closure.py'})
        stage='ASSETS'
        closure_raw=read(ROOT/'closure.py',(3654,'47d5bdf401fe1686ccbb522c0195090067db6ba55e2c61a162ba0c50461c775c'))
        expected=parse(read(CAPSULE/'dependencies.json',(2871,'ffc6d2208c2f7b34f10cd5aa352e1c1542e8fd8f0b6527baaae8efeaf9e23b3e')))
        require(type(expected) is dict and len(expected)==24 and all(type(n) is str and n and '\\' not in n and ':' not in n
                and all(p not in ('','.','..') for p in n.split('/')) for n in expected))
        raw={name:read(CAPSULE/name,pin) for name,pin in expected.items()}
        integration=definitions(raw['tools/package8-next-disabled-integration.py'],'closure_integration',CAPSULE/'tools/package8-next-disabled-integration.py')
        closure=definitions(closure_raw,'preservation_contract',ROOT/'closure.py')
        # Inject only the exact already hash-verified integration dependency;
        # do not change verify or the original capsule on disk.
        closure.integration=lambda:integration
        backend=definitions(raw['tools/package8-disabled-readback-diagnostic.py'],'bounded_read_transport',CAPSULE/'tools/package8-disabled-readback-diagnostic.py')
        backend.ROOT=ROOT
        session_raw=read(DIAG/'diagnostic.py',(14345,'d7e8bd20b38e27e036d38541d40a791c01cfb8e6b4e5230c9180d0b39602e7f5'))
        session=method(session_raw,(14345,'d7e8bd20b38e27e036d38541d40a791c01cfb8e6b4e5230c9180d0b39602e7f5'),'ReadOnly','session')
        snapshot=method(raw['tools/package8-next-disabled-cloud-adapter.py'],
            (13533,'b70ee1e5c46372181c3943fbbf3dd98b67b3472a435679a13aca191e58836f04'),'Adapter','snapshot')
        stage='INPUTS'
        read(RECHECK/'recheck.py',(11329,'14624de510a2ae28688ac0d720c825e70fc340151cdc22b3ffb4042a9c5a746b'))
        input_pins=parse(read(DIAG/'input-pins.json'))
        require(type(input_pins) is dict and len(input_pins)==4
                and {'preflight.json','patch-attempt.json','failure.json'}<=set(input_pins)
                and all(n in {'preflight.json','patch-attempt.json','failure.json'} or re.fullmatch(r'operation-[0-9]{3}\.json',n) for n in input_pins))
        inputs={name:read(CAPSULE/name,pin) for name,pin in input_pins.items()}
        prepared=parse(inputs['preflight.json']); observation_raw=read(DIAG/'observations.json',cap=6*CAP)
        recheck_raw=read(RECHECK/'result.json'); recheck=parse(recheck_raw)
        wanted={'status':'MATCH_NOT_ACCEPTANCE','reason':'SAVED_PROVIDER_CHECKS_MATCH','stage':'POSTCHECK',
            'savedEvidenceOnly':True,'observationSha256':hashlib.sha256(observation_raw).hexdigest(),
            'credentialsUsed':False,'apiRequests':0,'operationCarrierReconstructed':True,
            'failureTimeObservation':False,'finalPreservationVerified':False,'releaseReady':False}
        require(integration.plan.corrected.init.same(recheck,wanted))
        payload=read(PARENT/'readonly-managed-source-bytes-6dcf5a2-source.zip',
            (154004,'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6'))
        read(PARENT/'readonly-managed-source-bytes-6dcf5a2-result.json',
            (853,'a86d6dd74206c4f6765c95cc6bee30df64af11bf43740f8de08da5d468d84453'))
        integration.verify_before_patch(prepared,prepared['request']['before'],payload,dict(integration.plan.SOURCE_METADATA))
        save('attempt.claim',{'target':integration.identity(),'readOnly':True,'attemptConsumed':True})
        save('input-pins.json',{'oldInputs':input_pins,'observationSha256':hashlib.sha256(observation_raw).hexdigest(),
                               'savedRecheckSha256':hashlib.sha256(recheck_raw).hexdigest()})
        io=Collector(integration,backend,session,snapshot); stage='COLLECTION'
        result=collect(io,closure,prepared,observation_raw,recheck,payload)
        stage='COMPLETE'; status='PRESERVATION_MATCH_PENDING_REVIEW'
        save('result.json',{'status':status,'cli':io.cli,'http':io.http,'checks':result,
            'authenticatedReadOnlyCollectionCompleted':True,'releaseReady':False,'retryAllowed':False})
    except Exception:
        status='STOP'
        if io is not None and io.phase in {'SESSION','TARGET_BEFORE','SNAPSHOT','SOURCE','RUN','POLICY','TARGET_AFTER','CLOSURE'}:
            stage=io.phase
        if io is not None:
            try: save('result.json',{'status':'STOP','stage':stage,'cli':io.cli,'http':io.http,'releaseReady':False,'retryAllowed':False})
            except Exception: pass
    finally:
        if io is not None: io.token=None
    allowed={'LOCAL','ACCOUNT','CONTEXT','PROJECT','TOKEN','SNAPSHOT','TARGET_BEFORE','uploadIam','managedIam','SOURCE','RUN','POLICY','TARGET_AFTER'}
    print('P8_NEXT_PRESERVATION_RESULT|'+status)
    print('P8_NEXT_PRESERVATION_STAGE|'+stage)
    print('P8_NEXT_PRESERVATION_LAST|'+(io.last if io is not None and io.last in allowed else 'LOCAL'))
    print('P8_NEXT_PRESERVATION_COUNTS|CLI='+str(io.cli if io else 0)+'|HTTP='+str(io.http if io else 0))
    print('P8_NEXT_PRESERVATION_BOUNDARY build=False grants=False retry=False release=False')
    return 0 if status=='PRESERVATION_MATCH_PENDING_REVIEW' else 1

if __name__=='__main__': raise SystemExit(main())
