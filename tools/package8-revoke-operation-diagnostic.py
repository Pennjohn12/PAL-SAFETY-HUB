"""Approved four session commands/one saved-operation GET; no retry/mutation."""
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
import types

PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
CAPSULE=PARENT/'next-disabled-revoke-20261022-v1'
ROOT=PARENT/'revoke-operation-diagnostic-569ed25'
PROJECT='pal-safety-hub-staging'
ACCOUNT='jvpanettiere@gmail.com'
TARGET='projects/'+PROJECT+'/locations/us-central1/functions/revokeEmployeeLinkV1'
GCLOUD='/usr/lib/google-cloud-sdk/bin/gcloud'
CAP=2097152
OP_SHA='132abbdb67dc8454293c832e81b8930628b649283b63f5d7ec99b8e0bc1d8c3f'

def require(ok):
    if not ok: raise ValueError('OPERATION_DIAGNOSTIC_FAILED')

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

def read(path,sha=None):
    require(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid()
                and stat.S_IMODE(a.st_mode)==0o600 and 0<a.st_size<=CAP)
        with os.fdopen(fd,'rb',closefd=False) as stream: raw=stream.read(CAP+1)
        b=os.fstat(fd)
        require(len(raw)==a.st_size and all(getattr(a,k)==getattr(b,k) for k in
                ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        if sha is not None: require(hashlib.sha256(raw).hexdigest()==sha)
        return raw
    finally: os.close(fd)

def save(name,value):
    require(name in {'attempt.claim','observation.json','result.json'})
    directory(ROOT); raw=canonical(value)+b'\n'; require(len(raw)<=CAP)
    fd=os.open(ROOT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        require(f.write(raw)==len(raw)); f.flush(); os.fsync(f.fileno())

def definition(path,sha):
    raw=read(path,sha); m=types.ModuleType('pinned_operation_dependency'); m.__file__=str(path)
    exec(compile(raw,str(path),'exec'),m.__dict__); return m

REASONS=frozenset({'SOURCE_ACCESS_REPORTED','BUILD_ACCESS_REPORTED','SCALING_ARGUMENT_REPORTED',
    'ENTRY_POINT_REPORTED','CONTAINER_START_REPORTED','ENVIRONMENT_ARGUMENT_REPORTED',
    'BUILD_FAILURE_REPORTED','MULTIPLE_CATEGORIES','UNCLASSIFIED_PROVIDER_ERROR'})

def classify(value,saved):
    require(type(value) is dict and set(value)<={'name','metadata','done','error','response'}
            and value.get('name')==saved['name'] and value.get('done') is True
            and 'response' not in value and type(value.get('metadata')) is dict)
    meta=value['metadata']
    require(meta.get('@type')=='type.googleapis.com/google.cloud.functions.v2.OperationMetadata'
            and meta.get('target')==TARGET and meta.get('verb')=='update'
            and meta.get('apiVersion')=='v2' and meta.get('cancelRequested',False) is False)
    error=value.get('error')
    require(type(error) is dict and set(error)<={'code','message','details'}
            and type(error.get('code')) is int and error['code']==3)
    message=error.get('message',''); require(type(message) is str and len(message)<=65536)
    # These are coarse textual reports, not independent proof of root cause.
    # Never echo a match, provider text, identifier, URL or exception.
    msg=message.casefold(); matches=set()
    access=any(t in msg for t in ('permission','access denied','not authorized'))
    if 'source' in msg and access: matches.add('SOURCE_ACCESS_REPORTED')
    if 'build' in msg and access: matches.add('BUILD_ACCESS_REPORTED')
    if 'instance' in msg and any(t in msg for t in ('maximum','minimum','maxinstance','mininstance')):
        matches.add('SCALING_ARGUMENT_REPORTED')
    if any(t in msg for t in ('entry point','entrypoint','function target')): matches.add('ENTRY_POINT_REPORTED')
    if any(t in msg for t in ('container failed to start','healthcheck','health check','failed to listen')):
        matches.add('CONTAINER_START_REPORTED')
    if any(t in msg for t in ('environment variable','firebase_config')): matches.add('ENVIRONMENT_ARGUMENT_REPORTED')
    if not matches and any(t in msg for t in ('build failed','build failure')): matches.add('BUILD_FAILURE_REPORTED')
    reason=next(iter(matches)) if len(matches)==1 else 'MULTIPLE_CATEGORIES' if matches else 'UNCLASSIFIED_PROVIDER_ERROR'
    require(reason in REASONS)
    return {'reason':reason,'operationDone':True,'operationFailed':True,'errorCode':3,
            'buildIdentityPresent':bool(meta.get('buildName')),'rootCauseIndependentlyVerified':False,
            'releaseReady':False}

class Reader:
    def __init__(self,backend,context):
        self.backend=backend; self.context=context; self.cli=0; self.http=0; self.token=None
        self.commands=[
            [GCLOUD,'auth','list','--filter=status:ACTIVE','--format=value(account)','--project='+PROJECT],
            [GCLOUD,'config','list','--project='+PROJECT,'--account='+ACCOUNT,'--format=json'],
            [GCLOUD,'projects','describe',PROJECT,'--project='+PROJECT,'--account='+ACCOUNT,
             '--format=json(projectId,projectNumber,lifecycleState)'],
            [GCLOUD,'auth','print-access-token','--account='+ACCOUNT,'--project='+PROJECT]]

    def session(self):
        require(self.cli==0 and self.http==0)
        for index,args in enumerate(self.commands):
            self.cli+=1
            raw=self.backend.command(args,16384 if index==3 else CAP)
            require(type(raw) is bytes and len(raw)<=(16384 if index==3 else CAP))
            if index==0: require(raw==(ACCOUNT+'\n').encode())
            elif index==1:
                obj=parse(raw); self.context.require_standard_context(obj)
                require(obj.get('core',{}).get('account')==ACCOUNT and obj['core'].get('project')==PROJECT)
                require(all(type(obj.get(k,{})) is dict and not obj.get(k,{}) for k in ('storage','iam','functions','builds','run')))
            elif index==2:
                obj=parse(raw); require(type(obj) is dict and obj.get('projectId')==PROJECT
                    and str(obj.get('projectNumber'))=='353920863212' and obj.get('lifecycleState')=='ACTIVE')
            else:
                require(re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,16382}\n',raw))
                self.token=raw[:-1].decode('ascii')

    def get(self,saved):
        require(self.cli==4 and self.http==0 and self.token is not None
                and type(saved) is dict and set(saved)=={'name','done','failed','errorCode'}
                and saved['done'] is True and saved['failed'] is True and type(saved['errorCode']) is int and saved['errorCode']==3)
        name=saved['name']
        require(type(name) is str and re.fullmatch(r'projects/pal-safety-hub-staging/locations/us-central1/operations/[A-Za-z0-9_-]{1,128}',name))
        self.http+=1
        conn=http.client.HTTPSConnection('cloudfunctions.googleapis.com',timeout=30,context=ssl.create_default_context())
        try:
            conn.request('GET','/v2/'+name,headers={'Authorization':'Bearer '+self.token,'Accept-Encoding':'identity'})
            response=conn.getresponse()
            require(type(response.status) is int and response.status==200
                    and response.getheader('Content-Encoding','identity')=='identity')
            raw=response.read(CAP+1); require(len(raw)<=CAP)
            return parse(raw)
        finally: conn.close()

def main(argv=None):
    reader=None; stage='LOCAL'; status='STOP'; result=None
    try:
        args=sys.argv[1:] if argv is None else argv
        require(len(args)==2 and args[0]=='--sha256' and re.fullmatch('[0-9a-f]{64}',args[1]))
        directory(PARENT); directory(CAPSULE); directory(ROOT)
        require(Path(__file__)==ROOT/'diagnostic.py')
        read(ROOT/'diagnostic.py',args[1])
        saved=parse(read(CAPSULE/'operation-024.json',OP_SHA))
        require(set(saved)=={'name','done','failed','errorCode'})
        backend=definition(CAPSULE/'tools/package8-disabled-readback-diagnostic.py',
                           '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9')
        context=definition(CAPSULE/'tools/package8-sdk14-build-context.py',
                           '2570397bf4dfd37d7becb2e7a5401e26fae6c28df5a764dbe5aca9d3ad648216')
        backend.ROOT=ROOT
        save('attempt.claim',{'readOnly':True,'operationSha256':OP_SHA,'retryAllowed':False})
        reader=Reader(backend,context); stage='SESSION'; reader.session()
        stage='OPERATION'; observed=reader.get(saved)
        save('observation.json',observed)
        stage='CLASSIFY'; result=classify(observed,saved)
        result.update(cli=reader.cli,http=reader.http,observationSha256=hashlib.sha256(canonical(observed)+b'\n').hexdigest())
        save('result.json',result); status='READ_ONLY_DIAGNOSIS_COMPLETE'; stage='COMPLETE'
    except Exception:
        try: save('result.json',{'status':'STOP','stage':stage,'releaseReady':False,'retryAllowed':False})
        except Exception: pass
    finally:
        if reader is not None: reader.token=None
    print('P8_REVOKE_DIAGNOSTIC_RESULT|'+status)
    print('P8_REVOKE_DIAGNOSTIC_STAGE|'+stage)
    print('P8_REVOKE_DIAGNOSTIC_REASON|'+(result['reason'] if result is not None else 'CHECK_FAILED'))
    print('P8_REVOKE_DIAGNOSTIC_COUNTS|CLI='+str(reader.cli if reader else 0)+'|HTTP='+str(reader.http if reader else 0))
    print('P8_REVOKE_DIAGNOSTIC_BOUNDARY build=False grants=False retry=False release=False')
    return 0 if status=='READ_ONLY_DIAGNOSIS_COMPLETE' else 1

if __name__=='__main__': raise SystemExit(main())
