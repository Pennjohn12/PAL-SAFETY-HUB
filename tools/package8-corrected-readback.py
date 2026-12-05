"""One approved metadata-only verification. No rebuild, grant or retry."""
from datetime import datetime, timezone
import hashlib
import http.client
import os
from pathlib import Path
import ssl
import stat
import sys
import types

ROOT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
RUNNER=ROOT/'tools/package8-corrected-update-run.py'
RUNNER_PIN=(2157,'132410364976c8749d13bcbb2eddab8fbea16c98a3abf14f706e09654faef118')
OP='projects/pal-safety-hub-staging/locations/us-central1/operations/operation-1792517979986-65e491d735bf2-e98f61a8-3b943cf9'
PREFIX='readonly-verify-641c62b-'


def require(ok):
    if not ok: raise ValueError('READBACK_INVALID')


def read_private(path,cap=2097152):
    require(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid() and stat.S_IMODE(a.st_mode)==0o600 and a.st_size<=cap)
        raw=os.read(fd,cap+1); b=os.fstat(fd)
        require(len(raw)==a.st_size and all(getattr(a,k)==getattr(b,k) for k in
                ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        return raw
    finally: os.close(fd)


def definitions(path,pin):
    raw=read_private(path)
    require((len(raw),hashlib.sha256(raw).hexdigest())==pin)
    m=types.ModuleType(path.name); m.__file__=str(path)
    exec(compile(raw,str(path),'exec'),m.__dict__)
    return m


def load():
    runner=definitions(RUNNER,RUNNER_PIN); base=runner.adapter()
    base.directory(ROOT)
    for d in base.DIRECTORIES: base.directory(ROOT/d)
    for name,pin in base.PINS.items(): base.read_pinned(ROOT/name,*pin)
    corrected=definitions(ROOT/'tools/package8-corrected-update-plan.py',base.PINS['tools/package8-corrected-update-plan.py'])
    integration=definitions(ROOT/'tools/package8-corrected-update-integration.py',base.PINS['tools/package8-corrected-update-integration.py'])
    flow=integration.configure(corrected)
    upload=definitions(ROOT/'tools/package8-sdk14-source-upload.py',base.PINS['tools/package8-sdk14-source-upload.py'])
    transport=definitions(ROOT/'tools/package8-disabled-readback-diagnostic.py',base.PINS['tools/package8-disabled-readback-diagnostic.py'])
    transport.ROOT=ROOT
    payload=base.read_pinned(ROOT/'source.zip',*base.PINS['source.zip'])
    return base,flow,upload,transport,payload


def execute(base,flow,upload,transport,payload):
    record={'status':'STOP','stage':'CLAIM','http':[],'retryAllowed':False,'buildPerformed':False}
    io=base.CloudIO(flow,upload,transport)
    def save(name,value):
        require(name in ('attempt.claim','result.json')); base.directory(ROOT)
        raw=flow.plan.canonical(value)+b'\n'; require(len(raw)<=32768)
        fd=os.open(ROOT/(PREFIX+name),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:
            require(stream.write(raw)==len(raw)); stream.flush(); os.fsync(stream.fileno())
    io.save=save
    original_api=io.api
    def get_only(host,path,body=None,method='GET'):
        require(method=='GET' and body is None and io.http<6)
        return original_api(host,path,body,method)
    io.api=get_only
    def http_once(host,path,body,headers,method):
        require(method=='GET' and body is None)
        item={'stage':io.observation,'httpStatus':None}; record['http'].append(item)
        connection=http.client.HTTPSConnection(host,timeout=30,context=ssl.create_default_context())
        try:
            connection.request('GET',path,None,headers)
            response=connection.getresponse(); item['httpStatus']=response.status
            raw=response.read(2097153)
            if response.status!=200: raise ValueError('HTTP_STATUS')
            if len(raw)>2097152: raise ValueError('HTTP_SIZE')
            return {},raw
        finally: connection.close()
    old_http=upload.http_once; upload.http_once=http_once
    try:
        io.claim({'readOnlyVerification':True,'operation':OP})
        record['stage']='SAVED_REQUEST'
        preflight=upload.parse(read_private(ROOT/'preflight.json'))
        attempt=upload.parse(read_private(ROOT/'patch-attempt.json'))
        operation=upload.parse(read_private(ROOT/'operation-004.json'))
        require(operation.get('name')==OP and operation.get('done') is True and operation.get('failed') is False)
        request=flow.plan.make_request(preflight['before'],payload)
        require(flow.plan.init.same(preflight['body'],request['body']) and preflight['mask']==request['mask']
                and attempt['function']==flow.plan.FUNCTION and attempt['requestSha256']==flow.plan.digest(request['body']))
        record['stage']='COLLECT'
        observed=io.collect()
        record['stage']='VERIFY'
        checked=flow.plan.verify_complete(request=request,started=attempt['started'],
            completed=datetime.now(timezone.utc).isoformat().replace('+00:00','Z'),**observed)
        if operation.get('build'): require(operation['build']==checked['build'])
        record.update(status='READONLY_CHAIN_VERIFIED',checks=checked,
                      protectedInventoryRechecked=False,operation=OP)
    except Exception as error:
        allowed=flow.SAFE_REASONS|{'HTTP_STATUS','HTTP_SIZE','READBACK_INVALID','SOURCE_SCHEMA','SOURCE_SCOPE',
                                 'SOURCE_UNION','PROVENANCE_SCHEMA','BUILD_SOURCE_BINDING'}
        reason=error.args[0] if len(error.args)==1 and type(error.args[0]) is str else None
        record['reason']=reason if reason in allowed else 'UNCLASSIFIED'
    finally:
        record['cli']=io.cli; record['httpGets']=io.http; record['observation']=io.observation
        io.token=None; upload.http_once=old_http
    try: save('result.json',record)
    except Exception: record={'status':'STOP','stage':'EVIDENCE','retryAllowed':False,'buildPerformed':False}
    print('P8_READONLY_VERIFY|'+flow.plan.canonical(record).decode('ascii'))
    return 0 if record['status']=='READONLY_CHAIN_VERIFIED' else 1


def main():
    try:
        require(sys.argv[1:]==['--verify-once'])
        args=load()
    except Exception:
        print('P8_READONLY_VERIFY_STOP|LOCAL'); return 1
    return execute(*args)


if __name__=='__main__': sys.exit(main())
