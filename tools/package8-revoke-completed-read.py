"""One approved 18-command/11-GET readback. No update, cleanup or retry surface."""
import ast
from datetime import datetime,timezone
import hashlib
import http.client
import os
from pathlib import Path
import re
import ssl
import sys
import types
from urllib.parse import quote

PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
CAPSULE=PARENT/'revoke-retry-d81de70'
ROOT=PARENT/'revoke-readback-3775214'
CORE_PIN=(13750,'1f28774b16aa6515358e5d71239ef44b95475acfada6c5ac636834025ed520cd')
MANIFEST_PIN=(3222,'60368380b39b1e3a7cc167872c008c4bfca18649080a70b2f786e2c90155b493')
DIAG_PIN=(14345,'d7e8bd20b38e27e036d38541d40a791c01cfb8e6b4e5230c9180d0b39602e7f5')
CHECKER_SHA='2358f206fe77fb063b73fdaedac9f329f02c52eacd524415f59901a81404ea5e'

def require(ok,reason='COMPLETED_READ_CHECK_FAILED'):
    if not ok: raise ValueError(reason)

def load_core():
    # Bootstrap repeats the stable regular/non-link/current-UID gates before
    # using the pinned core. Never follow an unverified import path.
    import stat
    path=ROOT/'preservation-core.py'
    for parent in (PARENT,ROOT):
        s=parent.lstat()
        require(parent.resolve(strict=True)==parent and stat.S_ISDIR(s.st_mode)
                and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)
    require(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd); require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid()
            and stat.S_IMODE(a.st_mode)==0o600 and a.st_size==CORE_PIN[0])
        with os.fdopen(fd,'rb',closefd=False) as f: raw=f.read(CORE_PIN[0]+1)
        b=os.fstat(fd)
        require((len(raw),hashlib.sha256(raw).hexdigest())==CORE_PIN and all(getattr(a,k)==getattr(b,k)
            for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
    finally: os.close(fd)
    m=types.ModuleType('completed_read_core'); m.__file__=str(path)
    exec(compile(raw,str(path),'exec'),m.__dict__); m.ROOT=ROOT
    return m

def storage(c):
    def save(name,value):
        require(name in {'attempt.claim','input-pins.json','observations.json','snapshot.json','result.json'}
            |{f'command-{n:02}.json' for n in range(5,19)}|{f'metadata-{n:02}.json' for n in range(1,12)})
        c.directory(ROOT); raw=c.canonical(value)+b'\n'; require(len(raw)<=12*c.CAP)
        fd=os.open(ROOT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:
            require(f.write(raw)==len(raw)); f.flush(); os.fsync(f.fileno())
    c.save=save

def collector(c):
    class Read(c.Collector):
        def __init__(self,*args):
            super().__init__(*args)
            self.expected=['OPERATION','TARGET_BEFORE','RUN','POLICY','BUILD','REVISION','MANAGED',
                           'uploadIam','managedIam','SOURCE','TARGET_AFTER']
        def _exchange(self,label):
            self.budget()
            require(self.token is not None and self.cli>=4 and self.http<11 and label==self.expected[self.http])
            host,path=self.routes[label]
            require(type(host) is str and type(path) is str and host in {
                'cloudfunctions.googleapis.com','run.googleapis.com','cloudbuild.googleapis.com','storage.googleapis.com'}
                and path.startswith('/') and '\r' not in path and '\n' not in path)
            self.http+=1; self.last=label; self.code=None
            conn=http.client.HTTPSConnection(host,timeout=30,context=ssl.create_default_context())
            try:
                conn.request('GET',path,headers={'Authorization':'Bearer '+self.token,'Accept-Encoding':'identity'})
                response=conn.getresponse()
                if type(response.status) is int and 100<=response.status<=599: self.code=response.status
                require(response.status==200 and response.getheader('Content-Encoding','identity')=='identity')
                raw=response.read(c.CAP+1); require(len(raw)<=c.CAP)
                value=c.parse(raw); c.save(f'metadata-{self.http:02}.json',value)
                return value
            finally: conn.close()
    return Read

def collect(c,io,i,saved_operation):
    prefix='projects/pal-safety-hub-staging/locations/us-central1/operations/'
    require(type(saved_operation) is dict and type(saved_operation.get('name')) is str
            and re.fullmatch(re.escape(prefix)+r'[A-Za-z0-9_-]{1,128}',saved_operation['name']))
    io.routes['OPERATION']=('cloudfunctions.googleapis.com','/v2/'+saved_operation['name'])
    io.session(); io.phase='OBSERVATIONS'
    operation=io._exchange('OPERATION')
    require(i.plan.corrected.init.same(i.operation(operation,saved_operation['name']),saved_operation),'COMPLETED_OPERATION_DRIFT')
    require(saved_operation.get('done') is True and saved_operation.get('failed') is False and 'build' in saved_operation)
    after=io._exchange('TARGET_BEFORE'); io.target_reads=1
    run=io._exchange('RUN'); paths=i.readback_paths(after,run,operation)
    io.routes.update(POLICY=paths['privatePolicy'],BUILD=paths['build'],REVISION=paths['revision'])
    policy=io._exchange('POLICY'); build=io._exchange('BUILD'); revision=io._exchange('REVISION')
    provenance=after.get('buildConfig',{}).get('sourceProvenance')
    require(type(provenance) is dict and set(provenance)<={'resolvedStorageSource','fileHashes'})
    source=provenance.get('resolvedStorageSource')
    require(type(source) is dict and set(source)=={'bucket','object','generation'})
    managed=None
    if not i.plan.corrected.init.same(source,dict(i.plan.SOURCE)):
        require(source.get('bucket')==i.plan.SOURCE['bucket'] and source.get('object')==i.NEXT+'/function-source.zip'
            and type(source.get('generation')) is str and re.fullmatch('[1-9][0-9]{0,19}',source['generation']))
        io.routes['MANAGED']=('storage.googleapis.com','/storage/v1/b/'+source['bucket']+'/o/'+quote(source['object'],safe='')
            +'?generation='+source['generation']+'&fields=bucket,name,generation,size,md5Hash,contentType,timeCreated')
        managed=io._exchange('MANAGED')
    else: io.expected.remove('MANAGED')
    observed=datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z')
    values=dict(after=after,run=run,policy=policy,build=build,revision=revision,managed_metadata=managed)
    c.save('observations.json',{'observedAt':observed,'operation':operation,'values':values,
        'failureTimeObservations':False,'operationCarrierReconstructed':False})
    io.phase='PRESERVATION'; snapshot=io.snapshot(); c.save('snapshot.json',snapshot)
    source_metadata=io._exchange('SOURCE'); repeated=io._exchange('TARGET_AFTER')
    require(io.cli==io.dispatched==18 and io.http==len(io.expected) and io.http<=11 and not io.queue)
    require(i.plan.corrected.init.same(after,repeated),'READBACK_TARGET_DRIFT')
    return operation,values,observed,snapshot,source_metadata

def assets(c):
    c.directory(CAPSULE)
    manifest=c.parse(c.read(CAPSULE/'dependencies.json',MANIFEST_PIN))
    require(type(manifest) is dict and len(manifest)==27 and all(type(n) is str and n and '\\' not in n and ':' not in n
        and all(p not in ('','.','..') for p in n.split('/')) for n in manifest))
    raw={n:c.read(CAPSULE/n,pin) for n,pin in manifest.items()}
    def definitions(name): return c.definitions(raw['tools/'+name],name,CAPSULE/'tools'/name)
    contract=definitions('package8-revoke-retry-contract.py'); i=contract.integration()
    backend=definitions('package8-disabled-readback-diagnostic.py'); backend.ROOT=ROOT
    diag_path=PARENT/'next-disabled-approve-diagnosis-2d1ce3e/diagnostic.py'
    diag_raw=c.read(diag_path,DIAG_PIN); diag=c.definitions(diag_raw,'readback_diagnostic',diag_path)
    session=c.method(diag_raw,DIAG_PIN,'ReadOnly','session')
    snapshot=c.method(raw['tools/package8-next-disabled-cloud-adapter.py'],
        (13533,'b70ee1e5c46372181c3943fbbf3dd98b67b3472a435679a13aca191e58836f04'),'Adapter','snapshot')
    helper_raw=c.read(ROOT/'existing-service.py')
    require(hashlib.sha256(helper_raw).hexdigest()==CHECKER_SHA)
    helper=c.definitions(helper_raw,'existing_service_readback',ROOT/'existing-service.py')
    prepared=c.parse(c.read(CAPSULE/'preflight.json')); attempt=c.parse(c.read(CAPSULE/'patch-attempt.json'))
    failed_raw=c.read(CAPSULE/'failure.json'); operation_raw=c.read(CAPSULE/'operation-005.json')
    require(hashlib.sha256(failed_raw).hexdigest()=='a12c057a8120c5d6e78112937914ca134b87f1f84c35c9c8490ca15e3c927611')
    require(hashlib.sha256(operation_raw).hexdigest()=='59cc72619cf914c09f2b97ce2e70698596c9aa89a086f9d9ff3f19610ffa2d7f')
    failed=c.parse(failed_raw); saved=c.parse(operation_raw)
    require(failed.get('phase')=='POSTCHECK' and failed.get('patchAttempts')==1 and failed.get('polls')==5
        and failed.get('operation')==saved.get('name') and attempt.get('function')==i.identity()
        and attempt.get('bodySha256')==contract.BODY_PIN and i.flow.plan.digest(prepared['request']['body'])==contract.BODY_PIN)
    i.flow.plan.stamp(attempt.get('started'))
    before_raw=c.read(CAPSULE/'retry-preflight-run.json')
    require(hashlib.sha256(before_raw).hexdigest()==contract.RUN_PIN)
    before_run=c.parse(before_raw)
    require(hashlib.sha256(c.read(CAPSULE/'retry-preflight-policy.json')).hexdigest()==contract.POLICY_PIN)
    payload=c.read(PARENT/'readonly-managed-source-bytes-6dcf5a2-source.zip',
        (154004,'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6'))
    receipt=c.parse(c.read(PARENT/'readonly-managed-source-bytes-6dcf5a2-result.json',
        (853,'a86d6dd74206c4f6765c95cc6bee30df64af11bf43740f8de08da5d468d84453')))
    i.verify_before_patch(prepared,prepared['request']['before'],payload,dict(i.plan.SOURCE_METADATA))
    successor=helper.prepare(contract,i,before_run)
    known=diag.reasons({**raw,'helper.py':helper_raw})|{'COMPLETED_READ_CHECK_FAILED','COMPLETED_OPERATION_DRIFT','READBACK_TARGET_DRIFT'}
    return contract,i,backend,session,snapshot,diag,known,successor,prepared,attempt,saved,payload,receipt

def main():
    c=None; io=None; status='STOP'; stage='LOCAL'; reason='COMPLETED_READ_CHECK_FAILED'; known=set(); diag=None
    try:
        os.umask(0o077); c=load_core(); storage(c)
        require(Path(__file__)==ROOT/'reader.py' and len(sys.argv)==3 and sys.argv[1]=='--sha256'
            and re.fullmatch('[0-9a-f]{64}',sys.argv[2]))
        c.read(ROOT/'reader.py',((ROOT/'reader.py').lstat().st_size,sys.argv[2]))
        require({p.name for p in ROOT.iterdir()}=={'reader.py','existing-service.py','preservation-core.py'})
        stage='ASSETS'
        contract,i,backend,session,snapshot,diag,known,successor,prepared,attempt,saved,payload,receipt=assets(c)
        c.save('attempt.claim',{'readOnly':True,'attemptConsumed':True,'target':i.identity(),'retryAllowed':False})
        c.save('input-pins.json',{'preflightSha256':hashlib.sha256(c.read(CAPSULE/'preflight.json')).hexdigest(),
            'patchAttemptSha256':hashlib.sha256(c.read(CAPSULE/'patch-attempt.json')).hexdigest(),
            'beforeRunSha256':contract.RUN_PIN,'beforePolicySha256':contract.POLICY_PIN,
            'checkerSha256':CHECKER_SHA,'manifestSha256':MANIFEST_PIN[1]})
        io=collector(c)(i,backend,session,snapshot)
        operation,values,completed,final,source_metadata=collect(c,io,i,saved)
        stage='POSTCHECK'; io.phase=stage
        arguments=dict(prepared=prepared,payload=payload,source_metadata=source_metadata,source_byte_receipt=receipt,
            completed_operation=operation,started=attempt['started'],completed=completed,**values)
        historical_reason='NO_FAILURE_REPRODUCED'
        try: contract.postcheck(i).verify(**arguments)
        except Exception as error: historical_reason=diag.classify(error,known)[0]
        checked=successor.verify(**arguments)
        stage='PRESERVATION'; io.phase=stage
        preserved=i.verify_final(prepared,final,values['after'],payload,source_metadata)
        status='PROVIDER_AND_SELECTED_PRESERVATION_MATCH'; reason='ALL_READBACK_CHECKS_MATCH'; stage='COMPLETE'
        c.save('result.json',{'status':status,'historicalReason':historical_reason,'checks':checked,'preservation':preserved,
            'cli':io.cli,'http':io.http,'readOnly':True,'rawOperationRetrieved':True,'currentReadbackOnly':True,
            'failureTimeObservations':False,'independentImageAttestationVerified':False,'package8Complete':False,
            'releaseReady':False,'retryAllowed':False})
    except Exception as error:
        if io is not None and stage not in {'POSTCHECK','PRESERVATION'}: stage=io.phase
        if diag is not None: reason=diag.classify(error,known)[0]
        if c is not None:
            try: c.save('result.json',{'status':'STOP','stage':stage,'reason':reason,'cli':io.cli if io else 0,
                'http':io.http if io else 0,'releaseReady':False,'retryAllowed':False})
            except Exception: pass
    finally:
        if io is not None: io.token=None
    allowed={'LOCAL','ASSETS','SESSION','OBSERVATIONS','PRESERVATION','POSTCHECK','COMPLETE'}
    print('P8_REVOKE_COMPLETED_READ_RESULT|'+status)
    print('P8_REVOKE_COMPLETED_READ_STAGE|'+(stage if stage in allowed else 'LOCAL'))
    print('P8_REVOKE_COMPLETED_READ_REASON|'+reason)
    print('P8_REVOKE_COMPLETED_READ_COUNTS|CLI='+str(io.cli if io else 0)+'|HTTP='+str(io.http if io else 0))
    print('P8_REVOKE_COMPLETED_READ_BOUNDARY build=False grants=False appData=False deletion=False retry=False release=False')
    return 0 if status=='PROVIDER_AND_SELECTED_PRESERVATION_MATCH' else 1

if __name__=='__main__': raise SystemExit(main())
