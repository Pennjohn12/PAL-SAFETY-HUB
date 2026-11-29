"""One approved failed-revision startup read: 4 session commands, 2 GETs, 1 log query.

No request/access logs, paging, retries, grants, mutations or raw output.
The Logging POST is entries.list only, never a configuration/write method.
"""
from datetime import datetime,timedelta,timezone
import hashlib,http.client,json,os,re,ssl,stat,sys,types
from pathlib import Path

PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
CAPSULE=PARENT/'next-disabled-revoke-20261022-v1'
PRIOR=PARENT/'revoke-operation-diagnostic-569ed25'
ROOT=PARENT/'revoke-startup-diagnostic-84aa826'
PROJECT='pal-safety-hub-staging'
TARGET='projects/'+PROJECT+'/locations/us-central1/functions/revokeEmployeeLinkV1'
SERVICE='projects/'+PROJECT+'/locations/us-central1/services/revokeemployeelinkv1'
CAP=2097152
PRIOR_SHA='7934830e60682f3b3ee4006d5a82e9fe6a215ca1ad1c9a641cbcad5b34b3fe5a'
OP_SHA='132abbdb67dc8454293c832e81b8930628b649283b63f5d7ec99b8e0bc1d8c3f'
OBS_SHA='74d43dfbfb5487a4f4ab4dbdca1b26fb3f5a0ad232f8b90750d0d00d44555585'
STARTUP_SIGNATURE=r'(?i)(cannot find module|cannot find package|provided module can.t be loaded|could not load the function|function failed on loading user code|is not defined in the provided module|missing value for parameter|failed to resolve|out of memory|memory limit|syntaxerror|require is not defined)'
LOG_NAMES=('projects/'+PROJECT+'/logs/run.googleapis.com%2Fvarlog%2Fsystem',
           'projects/'+PROJECT+'/logs/run.googleapis.com%2Fstderr')

def require(ok):
    if not ok: raise ValueError('STARTUP_DIAGNOSTIC_CHECK_FAILED')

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
        require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid() and stat.S_IMODE(a.st_mode)==0o600 and 0<a.st_size<=CAP)
        with os.fdopen(fd,'rb',closefd=False) as f: raw=f.read(CAP+1)
        b=os.fstat(fd)
        require(len(raw)==a.st_size and all(getattr(a,k)==getattr(b,k) for k in
                ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        if sha is not None: require(hashlib.sha256(raw).hexdigest()==sha)
        return raw
    finally: os.close(fd)

def save(name,value):
    require(name in {'attempt.claim','input-pins.json','function.json','service.json','startup.json','result.json'})
    directory(ROOT); raw=canonical(value)+b'\n'; require(len(raw)<=CAP)
    fd=os.open(ROOT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        require(f.write(raw)==len(raw)); f.flush(); os.fsync(f.fileno())

def stamp(value):
    require(type(value) is str and re.fullmatch(r'2026-10-22T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z',value))
    return datetime.fromisoformat(value[:-1]+'+00:00')

def resource(value):
    require(type(value) is str and re.fullmatch(
        r'projects/(?:pal-safety-hub-staging|353920863212)/locations/us-central1/services/revokeemployeelinkv1(?:/revisions/revokeemployeelinkv1-[0-9]{5}-[a-z0-9]+)?',value))
    return value.replace('projects/353920863212/','projects/'+PROJECT+'/',1)

def window(patch,prepared,operation):
    require(type(patch) is dict and set(patch)=={'function','started','bodySha256'} and patch['function']==TARGET)
    require(type(prepared) is dict and type(prepared.get('request')) is dict)
    body=prepared['request'].get('body'); require(type(body) is dict and body.get('name')==TARGET
        and prepared['request'].get('target')=='revokeEmployeeLinkV1'
        and patch['bodySha256']==hashlib.sha256(canonical(body)).hexdigest())
    meta=operation['metadata']; require(meta.get('target')==TARGET and operation.get('done') is True)
    start=stamp(patch['started']); end=stamp(meta.get('endTime'))
    require(0<(end-start).total_seconds()<=2400)
    return start,end

def bind(function,service,operation,times):
    start,end=times
    require(type(function) is dict and function.get('name')==TARGET
            and type(function.get('serviceConfig')) is dict and resource(function['serviceConfig'].get('service'))==SERVICE
            and type(function.get('buildConfig')) is dict and function['buildConfig'].get('entryPoint')=='revokeEmployeeLinkV1'
            and function['buildConfig'].get('runtime')=='nodejs22')
    require(type(service) is dict and resource(service.get('name'))==SERVICE)
    full=service.get('latestCreatedRevision'); normalized=resource(full)
    require('/revisions/' in normalized)
    if service.get('latestReadyRevision'): require(normalized!=resource(service['latestReadyRevision']))
    revision=normalized.rsplit('/',1)[-1]
    condition=service.get('terminalCondition',{})
    conditions=service.get('conditions',[])
    require(type(condition) is dict and type(conditions) is list and all(type(c) is dict for c in conditions)
            and (condition.get('state')=='CONDITION_FAILED'
                 or any(c.get('type')=='Ready' and c.get('state')=='CONDITION_FAILED' for c in conditions)))
    require(start-timedelta(seconds=5)<=stamp(service.get('updateTime'))<=end+timedelta(seconds=5))
    require(start-timedelta(seconds=5)<=stamp(function.get('updateTime'))<=end+timedelta(seconds=5))
    message=operation['error'].get('message','')
    candidates=set(re.findall(r'(?<![a-z0-9-])revokeemployeelinkv1-[0-9]{5}-[a-z0-9]+(?![a-z0-9-])',message))
    if candidates: require(candidates=={revision})
    else:
        current=function['serviceConfig'].get('revision')
        require(current==revision or type(current) is str and resource(current)==normalized)
    return {'revision':revision,'start':start.isoformat().replace('+00:00','Z'),
            'end':end.isoformat().replace('+00:00','Z')}

def query(binding):
    revision=binding['revision']; require(re.fullmatch('revokeemployeelinkv1-[0-9]{5}-[a-z0-9]+',revision))
    stamp(binding['start']); stamp(binding['end'])
    text='\n'.join([
        'resource.type="cloud_run_revision"', 'resource.labels.project_id="'+PROJECT+'"',
        'resource.labels.location="us-central1"', 'resource.labels.service_name="revokeemployeelinkv1"',
        'resource.labels.revision_name="'+revision+'"',
        'timestamp>="'+binding['start']+'"', 'timestamp<="'+binding['end']+'"',
        'severity>=ERROR', 'NOT httpRequest:*',
        '(logName="'+LOG_NAMES[0]+'" OR (logName="'+LOG_NAMES[1]+'" AND '
        '(textPayload=~"'+STARTUP_SIGNATURE+'" OR jsonPayload.message=~"'+STARTUP_SIGNATURE+'")))'])
    return {'resourceNames':['projects/'+PROJECT],'filter':text,'orderBy':'timestamp asc','pageSize':10}

def classify(logs,binding):
    require(type(logs) is dict and set(logs)<={'entries','nextPageToken'} and type(logs.get('nextPageToken','')) is str
            and len(logs.get('nextPageToken',''))<=4096)
    entries=logs.get('entries',[]); require(type(entries) is list and len(entries)<=10)
    categories=set(); modules=set()
    allowed_modules={'firebase-admin','firebase-functions','@google-cloud/functions-framework',
        './firebase-admin-compat','./employee-link-production-binding','./employee-link-service',
        './endpoint-handlers','./callable-error','./guarded-dispatch','./employee-link-policy',
        './employee-link-transaction-adapter'}
    for entry in entries:
        require(type(entry) is dict and entry.get('logName') in LOG_NAMES and 'httpRequest' not in entry
                and entry.get('severity') in {'ERROR','CRITICAL','ALERT','EMERGENCY'})
        r=entry.get('resource'); require(type(r) is dict and r.get('type')=='cloud_run_revision')
        labels=r.get('labels'); require(type(labels) is dict and labels.get('project_id')==PROJECT
            and labels.get('location')=='us-central1' and labels.get('service_name')=='revokeemployeelinkv1'
            and labels.get('revision_name')==binding['revision'])
        require(stamp(binding['start'])<=stamp(entry.get('timestamp'))<=stamp(binding['end']))
        text=entry.get('textPayload')
        if text is None:
            obj=entry.get('jsonPayload'); require(type(obj) is dict); text=obj.get('message')
        require(type(text) is str and len(text)<=65536)
        if entry['logName']==LOG_NAMES[1]: require(re.search(STARTUP_SIGNATURE,text) is not None)
        msg=text.casefold()
        if 'cannot find module' in msg or 'cannot find package' in msg:
            categories.add('MISSING_MODULE_REPORTED')
            for name in re.findall(r"(?:Cannot find module|Cannot find package) ['\"]([^'\"]{1,256})['\"]",text,re.I):
                if name in allowed_modules: modules.add(name)
        if any(t in msg for t in ('provided module can\'t be loaded','could not load the function','function failed on loading user code')):
            categories.add('MODULE_LOAD_FAILURE_REPORTED')
        if 'is not defined in the provided module' in msg: categories.add('ENTRY_POINT_MISSING_REPORTED')
        if 'syntaxerror' in msg or 'require is not defined' in msg: categories.add('SYNTAX_OR_MODULE_FORMAT_REPORTED')
        if 'out of memory' in msg or 'memory limit' in msg: categories.add('MEMORY_FAILURE_REPORTED')
        if 'failed to resolve' in msg or 'missing value for parameter' in msg:
            if 'pal_employee_link_activation_mode' in msg: categories.add('ACTIVATION_PARAMETER_REPORTED')
            elif 'pal_employee_link_service_account' in msg: categories.add('SERVICE_ACCOUNT_PARAMETER_REPORTED')
            else: categories.add('STARTUP_PARAMETER_REPORTED')
        if not categories and any(t in msg for t in ('startup','probe','failed to listen','healthcheck')):
            categories.add('STARTUP_PROBE_FAILURE_ONLY')
    if not categories: categories.add('NO_MATCHED_STARTUP_ERRORS' if not entries else 'UNCLASSIFIED_STARTUP_ERROR')
    return {'categories':sorted(categories),'allowlistedMissingModules':sorted(modules),'entries':len(entries),
            'moreEntriesAvailable':bool(logs.get('nextPageToken')),'rootCauseIndependentlyVerified':False,'releaseReady':False}

def reader_class(base):
    class Reader(base.Reader):
        def exchange(self,label,binding=None):
            require(self.cli==4 and self.token is not None and self.http<3
                    and label==('FUNCTION','SERVICE','LOGS')[self.http])
            if label=='FUNCTION':
                host='cloudfunctions.googleapis.com'; path='/v2/'+TARGET+'?fields=name,state,updateTime,serviceConfig(service,revision),buildConfig(runtime,entryPoint)'; body=None
            elif label=='SERVICE':
                host='run.googleapis.com'; path='/v2/'+SERVICE+'?fields=name,updateTime,latestCreatedRevision,latestReadyRevision,terminalCondition,conditions'; body=None
            else:
                host='logging.googleapis.com'; path='/v2/entries:list'; body=canonical(query(binding))
            self.http+=1; self.last=label
            conn=http.client.HTTPSConnection(host,timeout=30,context=ssl.create_default_context())
            try:
                conn.request('POST' if label=='LOGS' else 'GET',path,body=body,
                    headers={'Authorization':'Bearer '+self.token,'Accept-Encoding':'identity','Content-Type':'application/json'})
                response=conn.getresponse()
                require(type(response.status) is int and response.status==200
                        and response.getheader('Content-Encoding','identity')=='identity')
                raw=response.read(CAP+1); require(len(raw)<=CAP)
                return parse(raw)
            finally: conn.close()
    return Reader

def dependencies():
    raw=read(PRIOR/'diagnostic.py',PRIOR_SHA)
    base=types.ModuleType('pinned_operation_reader'); base.__file__=str(PRIOR/'diagnostic.py')
    exec(compile(raw,str(PRIOR/'diagnostic.py'),'exec'),base.__dict__)
    backend=base.definition(CAPSULE/'tools/package8-disabled-readback-diagnostic.py',
         '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9')
    context=base.definition(CAPSULE/'tools/package8-sdk14-build-context.py',
         '2570397bf4dfd37d7becb2e7a5401e26fae6c28df5a764dbe5aca9d3ad648216')
    backend.ROOT=ROOT
    return base,backend,context

def main(argv=None):
    reader=None; stage='LOCAL'; result=None; status='STOP'
    try:
        args=sys.argv[1:] if argv is None else argv
        require(len(args)==2 and args[0]=='--sha256' and re.fullmatch('[0-9a-f]{64}',args[1]))
        for path in (PARENT,CAPSULE,PRIOR,ROOT): directory(path)
        require(Path(__file__)==ROOT/'diagnostic.py'); read(ROOT/'diagnostic.py',args[1])
        base,backend,context=dependencies()
        operation=parse(read(PRIOR/'observation.json',OBS_SHA)); saved=parse(read(CAPSULE/'operation-024.json',OP_SHA))
        base.classify(operation,saved)
        patch=read(CAPSULE/'patch-attempt.json'); prepared=read(CAPSULE/'preflight.json')
        times=window(parse(patch),parse(prepared),operation)
        save('attempt.claim',{'readOnly':True,'operationSha256':OP_SHA,'retryAllowed':False})
        save('input-pins.json',{'operationObservationSha256':OBS_SHA,'patchAttemptSha256':hashlib.sha256(patch).hexdigest(),
             'preflightSha256':hashlib.sha256(prepared).hexdigest()})
        reader=reader_class(base)(backend,context); stage='SESSION'; reader.session()
        stage='FUNCTION'; function=reader.exchange('FUNCTION'); save('function.json',function)
        stage='SERVICE'; service=reader.exchange('SERVICE'); save('service.json',service)
        stage='BINDING'; binding=bind(function,service,operation,times)
        stage='STARTUP_LOGS'; logs=reader.exchange('LOGS',binding); save('startup.json',logs)
        stage='CLASSIFY'; result=classify(logs,binding)
        result.update(cli=reader.cli,http=reader.http,revisionSha256=hashlib.sha256(binding['revision'].encode()).hexdigest(),
            logResponseSha256=hashlib.sha256(canonical(logs)+b'\n').hexdigest())
        save('result.json',result); status='READ_ONLY_STARTUP_DIAGNOSIS_COMPLETE'; stage='COMPLETE'
    except Exception:
        try: save('result.json',{'status':'STOP','stage':stage,'releaseReady':False,'retryAllowed':False})
        except Exception: pass
    finally:
        if reader is not None: reader.token=None
    print('P8_REVOKE_STARTUP_RESULT|'+status)
    print('P8_REVOKE_STARTUP_STAGE|'+stage)
    if result is not None:
        for category in result['categories']: print('P8_REVOKE_STARTUP_CATEGORY|'+category)
        for name in result['allowlistedMissingModules']: print('P8_REVOKE_STARTUP_ALLOWLISTED_MODULE|'+name)
        print('P8_REVOKE_STARTUP_ENTRIES='+str(result['entries']))
    print('P8_REVOKE_STARTUP_COUNTS|CLI='+str(reader.cli if reader else 0)+'|HTTP='+str(reader.http if reader else 0))
    print('P8_REVOKE_STARTUP_BOUNDARY changes=False retry=False raw_output=False release=False')
    return 0 if status=='READ_ONLY_STARTUP_DIAGNOSIS_COMPLETE' else 1

if __name__=='__main__': raise SystemExit(main())
