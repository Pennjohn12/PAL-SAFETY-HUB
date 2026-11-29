"""One approval-gated read-only diagnosis; never an update or acceptance runner."""
import ast
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import types
from urllib.parse import quote

PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
CAPSULE=PARENT/'next-disabled-approve-5e40012-v2'
ROOT=PARENT/'next-disabled-approve-diagnosis-2d1ce3e'
PROJECT='pal-safety-hub-staging'
ACCOUNT='jvpanettiere@gmail.com'
TARGET='projects/'+PROJECT+'/locations/us-central1/functions/approveEmployeeLinkV1'
SERVICE='projects/'+PROJECT+'/locations/us-central1/services/approveemployeelinkv1'
GCLOUD='/usr/lib/google-cloud-sdk/bin/gcloud'
CAP=2097152

def require(ok):
    if not ok: raise ValueError('DIAGNOSTIC_CHECK_FAILED')

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')

def parse(raw):
    def pairs(items):
        require(len(items)==len(dict(items))); return dict(items)
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:require(False))

def directory(path):
    s=path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISDIR(s.st_mode)
            and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)

def read(path,pin=None):
    require(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid()
                and stat.S_IMODE(a.st_mode)==0o600 and 0<a.st_size<=CAP)
        with os.fdopen(fd,'rb',closefd=False) as stream: raw=stream.read(CAP+1)
        b=os.fstat(fd)
        require(len(raw)==a.st_size and all(getattr(a,k)==getattr(b,k)
                for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        if pin is not None: require((len(raw),hashlib.sha256(raw).hexdigest())==tuple(pin))
        return raw
    finally: os.close(fd)

def save(name,value):
    require(name in {'attempt.claim','input-pins.json','observations.json','result.json'})
    directory(ROOT); raw=canonical(value)+b'\n'; require(len(raw)<=6*CAP)
    fd=os.open(ROOT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:
        require(stream.write(raw)==len(raw)); stream.flush(); os.fsync(stream.fileno())

def carrier(record):
    # Only normalized operation projection was retained by the stopped runner.
    # This explicit carrier is NOT a recovered raw operation or new observation.
    require(type(record) is dict and set(record)=={'name','done','failed','build'}
            and record['done'] is True and record['failed'] is False)
    prefix='projects/'+PROJECT+'/locations/us-central1/'
    require(type(record['name']) is str and re.fullmatch(re.escape(prefix)+r'operations/[A-Za-z0-9_-]{1,128}',record['name'])
            and type(record['build']) is str and re.fullmatch(re.escape(prefix)+r'builds/[A-Za-z0-9_-]{1,128}',record['build']))
    return {'name':record['name'],'done':True,'metadata':{
        '@type':'type.googleapis.com/google.cloud.functions.v2.OperationMetadata',
        'target':TARGET,'verb':'update','apiVersion':'v2','cancelRequested':False,'buildName':record['build']},
        'response':{'@type':'type.googleapis.com/google.cloud.functions.v2.Function','name':TARGET}}

def reasons(raw):
    # Trusted pinned source literals only; never normalize arbitrary backend text.
    found=set()
    for content in raw.values():
        if not content.startswith(b'{'):
            for node in ast.walk(ast.parse(content)):
                if isinstance(node,ast.Constant) and type(node.value) is str and re.fullmatch(r'[A-Z][A-Z0-9_]{2,95}',node.value):
                    found.add(node.value)
    return found

def classify(error,known):
    message=error.args[0] if len(error.args)==1 and type(error.args[0]) is str else None
    reason=message if message in known else 'UNCLASSIFIED_CHECK_FAILURE'
    stage=getattr(error,'provider_stage',None)
    return reason,stage if stage in {'BUILD_CHAIN','RUNTIME','COMPLETE'} else 'POSTCHECK'

def route_allowed(label,route):
    if type(route) is not tuple or len(route)!=2 or any(type(v) is not str for v in route): return False
    fixed={'FUNCTION':('cloudfunctions.googleapis.com','/v2/'+TARGET),
        'RUN':('run.googleapis.com','/v2/'+SERVICE),
        'POLICY':('run.googleapis.com','/v2/'+SERVICE+':getIamPolicy?options.requestedPolicyVersion=3')}
    if label in fixed: return route==fixed[label]
    host,path=route
    if label=='BUILD':
        return host=='cloudbuild.googleapis.com' and re.fullmatch('/v1/projects/'+PROJECT+r'/locations/us-central1/builds/[A-Za-z0-9_-]{1,128}',path) is not None
    if label=='REVISION':
        return host=='run.googleapis.com' and re.fullmatch(r'/v2/projects/(?:pal-safety-hub-staging|353920863212)/locations/us-central1/services/approveemployeelinkv1/revisions/approveemployeelinkv1-[0-9]{5}-[a-z0-9]+',path) is not None
    if label=='MANAGED':
        prefix='/storage/v1/b/gcf-v2-sources-353920863212-us-central1/o/approveEmployeeLinkV1%2Ffunction-source.zip?generation='
        suffix='&fields=bucket,name,generation,size,md5Hash,contentType,timeCreated'
        return host=='storage.googleapis.com' and re.fullmatch(re.escape(prefix)+r'[1-9][0-9]{0,19}'+re.escape(suffix),path) is not None
    return False

class ReadOnly:
    def __init__(self,transport,upload,context):
        self.transport,self.upload,self.context=transport,upload,context
        self.cli=0; self.http=0; self.token=None; self.last='LOCAL'; self.code=None

    def session(self):
        commands=[['auth','list','--filter=status:ACTIVE','--format=value(account)','--project='+PROJECT],
            ['config','list','--project='+PROJECT,'--account='+ACCOUNT,'--format=json'],
            ['projects','describe',PROJECT,'--project='+PROJECT,'--account='+ACCOUNT,
             '--format=json(projectId,projectNumber,lifecycleState)'],
            ['auth','print-access-token','--account='+ACCOUNT,'--project='+PROJECT]]
        require(self.cli==0 and self.http==0)
        for index,args in enumerate(commands):
            self.cli+=1; self.last=('ACCOUNT','CONTEXT','PROJECT','TOKEN')[index]
            raw=self.transport.command([GCLOUD,*args],16384 if index==3 else CAP)
            if index==0: require(raw==(ACCOUNT+'\n').encode())
            elif index==1:
                value=self.upload.parse(raw); self.context.require_standard_context(value)
                require(value.get('core',{}).get('account')==ACCOUNT and value.get('core',{}).get('project')==PROJECT)
                require(all(type(value.get(k,{})) is dict and not value.get(k,{}) for k in ('storage','iam','functions','builds','run')))
            elif index==2:
                value=self.upload.parse(raw)
                require(type(value) is dict and value.get('projectId')==PROJECT
                        and str(value.get('projectNumber'))=='353920863212' and value.get('lifecycleState')=='ACTIVE')
            else:
                require(type(raw) is bytes and re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,16382}\n',raw))
                self.token=raw[:-1].decode('ascii')

    def get(self,label,route):
        require(self.cli==4 and self.token is not None and self.http<6)
        require(label==('FUNCTION','RUN','POLICY','BUILD','REVISION','MANAGED')[self.http])
        require(route_allowed(label,route))
        self.http+=1; self.last=label; self.code=None
        connection=http.client.HTTPSConnection(route[0],timeout=30,context=ssl.create_default_context())
        try:
            connection.request('GET',route[1],headers={'Authorization':'Bearer '+self.token,'Accept-Encoding':'identity'})
            response=connection.getresponse()
            if type(response.status) is int and 100<=response.status<=599: self.code=response.status
            require(response.status==200 and response.getheader('Content-Encoding','identity')=='identity')
            raw=response.read(CAP+1); require(len(raw)<=CAP)
            return self.upload.parse(raw)
        finally: connection.close()

def main():
    io=None; stage='LOCAL'; status='STOP'; reason='DIAGNOSTIC_CHECK_FAILED'
    try:
        directory(PARENT); directory(CAPSULE); directory(ROOT)
        require(Path(__file__)==ROOT/'diagnostic.py' and len(sys.argv)==3 and sys.argv[1]=='--sha256'
                and re.fullmatch('[0-9a-f]{64}',sys.argv[2]))
        read(ROOT/'diagnostic.py',((ROOT/'diagnostic.py').lstat().st_size,sys.argv[2]))
        read(CAPSULE/'bootstrap.py',(7515,'259e967a9a2adf1667c200bf19efa1f904096cbc5c93c293c91465cb924937da'))
        expected=parse(read(CAPSULE/'dependencies.json',(2871,'ffc6d2208c2f7b34f10cd5aa352e1c1542e8fd8f0b6527baaae8efeaf9e23b3e')))
        require(type(expected) is dict and len(expected)==24)
        require(all(type(n) is str and n and '\\' not in n and ':' not in n
                    and all(p not in ('','.','..') for p in n.split('/')) for n in expected))
        raw={name:read(CAPSULE/name,pin) for name,pin in expected.items()}
        def definitions(name):
            key='tools/'+name; require(key in raw)
            module=types.ModuleType(name); module.__file__=str(CAPSULE/key)
            exec(compile(raw[key],str(CAPSULE/key),'exec'),module.__dict__); return module
        postcheck=definitions('package8-next-disabled-postcheck.py')
        integration=definitions('package8-next-disabled-integration.py')
        transport=definitions('package8-disabled-readback-diagnostic.py'); transport.ROOT=ROOT
        upload=definitions('package8-sdk14-source-upload.py')
        provider=definitions('package8-provider-metadata-verifier.py')
        known=reasons(raw)|set(provider.SAFE_REASONS)
        payload=read(PARENT/'readonly-managed-source-bytes-6dcf5a2-source.zip',
            (154004,'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6'))
        receipt=parse(read(PARENT/'readonly-managed-source-bytes-6dcf5a2-result.json',
            (853,'a86d6dd74206c4f6765c95cc6bee30df64af11bf43740f8de08da5d468d84453')))
        inputs={}
        def saved(name):
            value=read(CAPSULE/name); inputs[name]=[len(value),hashlib.sha256(value).hexdigest()]; return parse(value)
        prepared=saved('preflight.json'); attempt=saved('patch-attempt.json'); failed=saved('failure.json')
        require(type(failed) is dict and failed.get('phase')=='POSTCHECK' and failed.get('patchAttempts')==1
                and type(failed.get('polls')) is int and 0<=failed['polls']<=40)
        op=saved('operation-'+str(failed['polls']).zfill(3)+'.json')
        require(failed.get('operation')==op.get('name') and attempt.get('function')==TARGET
                and attempt.get('bodySha256')==hashlib.sha256(canonical(prepared['request']['body'])).hexdigest())
        raw_operation=carrier(op)
        metadata=dict(integration.plan.SOURCE_METADATA)
        integration.verify_before_patch(prepared,prepared['request']['before'],payload,metadata)
        integration.flow.plan.stamp(attempt.get('started'))
        save('attempt.claim',{'readOnly':True,'attemptConsumed':True,'target':TARGET})
        save('input-pins.json',inputs)
        io=ReadOnly(transport,upload,integration.flow.context); stage='SESSION'; io.session()
        stage='COLLECT'
        after=io.get('FUNCTION',('cloudfunctions.googleapis.com','/v2/'+TARGET))
        run=io.get('RUN',('run.googleapis.com','/v2/'+SERVICE))
        paths=integration.readback_paths(after,run,raw_operation)
        policy=io.get('POLICY',paths['privatePolicy']); build=io.get('BUILD',paths['build'])
        revision=io.get('REVISION',paths['revision']); managed=None
        source=after.get('buildConfig',{}).get('sourceProvenance',{}).get('resolvedStorageSource')
        require(type(source) is dict and set(source)=={'bucket','object','generation'})
        if not integration.plan.corrected.init.same(source,dict(integration.plan.SOURCE)):
            require(source.get('bucket')==integration.plan.SOURCE['bucket']
                    and source.get('object')=='approveEmployeeLinkV1/function-source.zip'
                    and type(source.get('generation')) is str and re.fullmatch('[1-9][0-9]{0,19}',source['generation']))
            route=('storage.googleapis.com','/storage/v1/b/'+source['bucket']+'/o/'+quote(source['object'],safe='')
                   +'?generation='+source['generation']+'&fields=bucket,name,generation,size,md5Hash,contentType,timeCreated')
            managed=io.get('MANAGED',route)
        completed=datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z')
        observations={'after':after,'run':run,'policy':policy,'build':build,'revision':revision,'managed_metadata':managed}
        save('observations.json',{'observedAt':completed,'values':observations,
            'operationCarrierReconstructedFromSavedProjection':True,'failureTimeObservations':False})
        stage='POSTCHECK'
        try:
            postcheck.verify(prepared,payload,metadata,receipt,raw_operation,
                started=attempt['started'],completed=completed,**observations)
        except Exception as error:
            reason,stage=classify(error,known); status='CHECK_FAILED'
        else: status='MATCH_NOT_ACCEPTANCE'; reason='NO_FAILURE_REPRODUCED'
        save('result.json',{'status':status,'reason':reason,'stage':stage,'cli':io.cli,'http':io.http,
            'currentReadbackOnly':True,'operationCarrierReconstructed':True,'finalPreservationVerified':False,
            'independentAttestationVerified':False,'releaseReady':False})
    except Exception:
        status='STOP'; reason='DIAGNOSTIC_CHECK_FAILED'
    finally:
        if io is not None: io.token=None
    print('P8_NEXT_POSTCHECK_DIAG_RESULT|'+status)
    print('P8_NEXT_POSTCHECK_DIAG_REASON|'+reason)
    print('P8_NEXT_POSTCHECK_DIAG_STAGE|'+stage)
    print('P8_NEXT_POSTCHECK_DIAG_COUNTS|CLI='+str(io.cli if io else 0)+'|HTTP='+str(io.http if io else 0))
    print('P8_NEXT_POSTCHECK_DIAG_PRESERVE retry=False release=False')
    return 0 if status in {'CHECK_FAILED','MATCH_NOT_ACCEPTANCE'} else 1

if __name__=='__main__':
    raise SystemExit(main())
