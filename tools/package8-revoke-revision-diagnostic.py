"""One exact failed-revision metadata GET and four session checks; no logs/writes."""
import hashlib,http.client,os,re,ssl,sys,types
from pathlib import Path
PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
PREVIOUS=PARENT/'revoke-startup-query-56e9ce7'
ROOT=PARENT/'revoke-revision-diagnostic-18732a4'
QUERY_PIN='ad1ac6cd3a137892d6525ed254d005aa4d913cc92ca6a2ba92be0383648c15bb'
CAP=2097152
REASONS={'COMMON_REASON_UNDEFINED','UNKNOWN','REVISION_FAILED','PROGRESS_DEADLINE_EXCEEDED',
    'CONTAINER_MISSING','CONTAINER_PERMISSION_DENIED','CONTAINER_IMAGE_UNAUTHORIZED',
    'CONTAINER_IMAGE_AUTHORIZATION_CHECK_FAILED','ENCRYPTION_KEY_PERMISSION_DENIED',
    'ENCRYPTION_KEY_CHECK_FAILED','SECRETS_ACCESS_CHECK_FAILED','INTERNAL','VPC_NETWORK_NOT_FOUND',
    'HEALTH_CHECK_CONTAINER_ERROR','HEALTH_CHECK_SKIPPED','ACTIVE_REVISION_LIMIT_REACHED',
    'MIN_INSTANCES_NOT_PROVISIONED','CUSTOMIZED_PATH_RESPONSE_PENDING'}

def require(ok):
    if not ok: raise ValueError('REVISION_DIAGNOSTIC_FAILED')

def dependencies():
    # Reuse the existing hash/private-file gates without calling any old main.
    path=PREVIOUS/'diagnostic.py'
    import stat
    require(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd); require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid() and stat.S_IMODE(a.st_mode)==0o600 and a.st_size==7889)
        with os.fdopen(fd,'rb',closefd=False) as f: raw=f.read(7890)
        b=os.fstat(fd); require(len(raw)==7889 and hashlib.sha256(raw).hexdigest()==QUERY_PIN
            and all(getattr(a,k)==getattr(b,k) for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
    finally: os.close(fd)
    q=types.ModuleType('saved_revision_binding'); q.__file__=str(path); exec(compile(raw,str(path),'exec'),q.__dict__)
    m,_=q.startup(); return q,m

def inputs(q,m):
    binding=q.saved_binding(m)
    service=m.parse(m.read(q.PREVIOUS/'service.json',q.INPUTS['service.json']))
    revision=service['latestCreatedRevision']; require(m.resource(revision).endswith('/revisions/'+binding['revision']))
    pins=m.parse(m.read(q.PREVIOUS/'input-pins.json'))
    prepared=m.parse(m.read(m.CAPSULE/'preflight.json',pins['preflightSha256']))
    expected=prepared['request']['body']['serviceConfig']
    require(type(expected) is dict and type(expected.get('environmentVariables')) is dict)
    env=expected['environmentVariables']
    require(env.get('FUNCTION_TARGET')=='revokeEmployeeLinkV1' and env.get('PAL_EMPLOYEE_LINK_ACTIVATION_MODE')=='disabled'
            and env.get('GCLOUD_PROJECT')==m.PROJECT)
    return revision,expected,binding

def classify(m,revision,expected,value):
    require(type(value) is dict and m.resource(value.get('name'))==m.resource(revision))
    service=value.get('service')
    require(service=='revokeemployeelinkv1' or type(service) is str and m.resource(service)==m.SERVICE)
    containers=value.get('containers'); require(type(containers) is list and len(containers)==1 and type(containers[0]) is dict)
    container=containers[0]; env=container.get('env',[])
    require(type(env) is list and len(env)<=128 and all(type(e) is dict and type(e.get('name')) is str for e in env))
    require(len({e['name'] for e in env})==len(env))
    actual={e['name']:e.get('value') for e in env}; wanted=expected['environmentVariables']
    require(all(type(k) is str and type(v) is str for k,v in wanted.items()))
    scaling=value.get('scaling',{}); require(type(scaling) is dict)
    limits=container.get('resources',{}).get('limits',{}); require(type(limits) is dict)
    ports=container.get('ports',[]); require(type(ports) is list and all(type(p) is dict for p in ports))
    probe=container.get('startupProbe',{}); require(type(probe) is dict)
    image=container.get('image','')
    checks={
        'runtimeIdentity':value.get('serviceAccount')==expected['serviceAccountEmail'],
        'timeout':value.get('timeout')==str(expected['timeoutSeconds'])+'s',
        'concurrency':type(value.get('maxInstanceRequestConcurrency')) is int and value['maxInstanceRequestConcurrency']==expected['maxInstanceRequestConcurrency'],
        'maximum':type(scaling.get('maxInstanceCount')) is int and scaling['maxInstanceCount']==expected['maxInstanceCount'],
        'minimum':type(scaling.get('minInstanceCount',0)) is int and scaling.get('minInstanceCount',0)==expected['minInstanceCount'],
        'memory':limits.get('memory')==expected['availableMemory'], 'cpu':limits.get('cpu')==expected['availableCpu'],
        'reviewedEnvironment':all(actual.get(k)==v for k,v in wanted.items()),
        'activationDisabled':actual.get('PAL_EMPLOYEE_LINK_ACTIVATION_MODE')=='disabled',
        'functionTarget':actual.get('FUNCTION_TARGET')=='revokeEmployeeLinkV1',
        'noSecretReferences':not any('valueSource' in e for e in env) and not value.get('volumes'),
        'targetImageRepository':type(image) is str and re.fullmatch(r'us-central1-docker\.pkg\.dev/pal-safety-hub-staging/pal-p8-build-artifacts/pal--safety--hub--staging__us--central1__revoke_employee_link_v1@sha256:[0-9a-f]{64}',image) is not None,
        'port8080':len(ports)==1 and type(ports[0].get('containerPort')) is int and ports[0]['containerPort']==8080}
    conditions=value.get('conditions'); require(type(conditions) is list and 1<=len(conditions)<=32 and all(type(c) is dict for c in conditions))
    states={c.get('state') for c in conditions if c.get('type')=='Ready'}
    require(len(states)==1 and next(iter(states)) in {'CONDITION_FAILED','CONDITION_PENDING','CONDITION_RECONCILING','CONDITION_SUCCEEDED'})
    reasons=set()
    for c in conditions:
        for key in ('reason','revisionReason'):
            if key in c: reasons.add(c[key] if type(c[key]) is str and c[key] in REASONS else 'OTHER_REASON_PRESENT')
    messages='\n'.join(c.get('message','') for c in conditions if type(c.get('message','')) is str).casefold()
    diagnostic={'commandOverridePresent':bool(container.get('command')),'argumentsPresent':bool(container.get('args')),
        'startupProbeTcp8080':type(probe.get('tcpSocket')) is dict and probe['tcpSocket'].get('port')==8080,
        'startupProbeHasHttpPath':bool(probe.get('httpGet')),
        'memoryFailureWording':'out of memory' in messages or 'memory limit' in messages,
        'missingModuleWording':'cannot find module' in messages or 'cannot find package' in messages,
        'portStartupWording':any(t in messages for t in ('port','startup','probe','failed to start'))}
    return {'checks':checks,'diagnostic':diagnostic,'readyState':next(iter(states)), 'conditionReasons':sorted(reasons),
        'reviewedConfigurationMatches':all(checks.values()),'imageAttestationVerified':False,
        'rootCauseIndependentlyVerified':False,'releaseReady':False}

def reader_class(base,m):
    class Reader(base.Reader):
        def revision_once(self,revision):
            require(self.cli==4 and self.http==0 and self.token is not None and '/revisions/' in m.resource(revision))
            self.http+=1
            conn=http.client.HTTPSConnection('run.googleapis.com',timeout=30,context=ssl.create_default_context())
            try:
                fields='name,service,createTime,conditions,serviceAccount,scaling,timeout,maxInstanceRequestConcurrency,containers,volumes'
                conn.request('GET','/v2/'+revision+'?fields='+fields,headers={'Authorization':'Bearer '+self.token,'Accept-Encoding':'identity'})
                response=conn.getresponse()
                require(type(response.status) is int and response.status==200 and response.getheader('Content-Encoding','identity')=='identity')
                raw=response.read(CAP+1); require(len(raw)<=CAP); return m.parse(raw)
            finally: conn.close()
    return Reader

def save(m,name,value):
    require(name in {'attempt.claim','revision.json','result.json'})
    m.directory(ROOT); raw=m.canonical(value)+b'\n'; require(len(raw)<=CAP)
    fd=os.open(ROOT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        require(f.write(raw)==len(raw)); f.flush(); os.fsync(f.fileno())

def main(argv=None):
    reader=None; m=None; result=None; stage='LOCAL'; status='STOP'
    try:
        args=sys.argv[1:] if argv is None else argv
        require(len(args)==2 and args[0]=='--sha256' and re.fullmatch('[0-9a-f]{64}',args[1]))
        q,m=dependencies()
        for p in (PARENT,PREVIOUS,ROOT): m.directory(p)
        require(Path(__file__)==ROOT/'diagnostic.py'); q.checked(ROOT/'diagnostic.py',args[1])
        revision,expected,binding=inputs(q,m)
        base,backend,context=m.dependencies(); backend.ROOT=ROOT
        save(m,'attempt.claim',{'readOnly':True,'revisionSha256':hashlib.sha256(revision.encode()).hexdigest(),'retryAllowed':False})
        reader=reader_class(base,m)(backend,context); stage='SESSION'; reader.session()
        stage='REVISION'; observed=reader.revision_once(revision); save(m,'revision.json',observed)
        stage='CLASSIFY'; result=classify(m,revision,expected,observed)
        result.update(cli=reader.cli,http=reader.http,observationSha256=hashlib.sha256(m.canonical(observed)+b'\n').hexdigest())
        save(m,'result.json',result); status='READ_ONLY_REVISION_DIAGNOSIS_COMPLETE'; stage='COMPLETE'
    except Exception:
        if m is not None:
            try: save(m,'result.json',{'status':'STOP','stage':stage,'retryAllowed':False,'releaseReady':False})
            except Exception: pass
    finally:
        if reader is not None: reader.token=None
    print('P8_REVOKE_REVISION_RESULT|'+status); print('P8_REVOKE_REVISION_STAGE|'+stage)
    if result is not None:
        print('P8_REVOKE_REVISION_READY|'+result['readyState'])
        for reason in result['conditionReasons']: print('P8_REVOKE_REVISION_REASON|'+reason)
        for key,value in result['checks'].items(): print('P8_REVOKE_REVISION_CHECK|'+key+'='+str(value))
        for key,value in result['diagnostic'].items(): print('P8_REVOKE_REVISION_INFO|'+key+'='+str(value))
    print('P8_REVOKE_REVISION_COUNTS|CLI='+str(reader.cli if reader else 0)+'|METADATA='+str(reader.http if reader else 0)+'|LOG_QUERY=0')
    print('P8_REVOKE_REVISION_BOUNDARY changes=False retry=False raw_output=False release=False')
    return 0 if status=='READ_ONLY_REVISION_DIAGNOSIS_COMPLETE' else 1

if __name__=='__main__': raise SystemExit(main())
