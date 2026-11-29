"""One revised startup-only query. Reuse saved exact revision/window; no metadata GET."""
import ast,hashlib,http.client,os,re,ssl,stat,sys,types
from pathlib import Path
PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
PREVIOUS=PARENT/'revoke-startup-diagnostic-84aa826'
ROOT=PARENT/'revoke-startup-query-56e9ce7'
CAP=2097152
STARTUP_PIN='79c89bbec25e85b3ff5b455b4cc08a090e513d0a8e44b925c741df4997fa7428'
SYSTEM_SIGNATURE=r'(?i)(startup|probe|failed to start|failed to listen|healthcheck|container exited|out of memory|memory limit)'
SEVERITIES={'DEFAULT','DEBUG','INFO','NOTICE','WARNING','ERROR','CRITICAL','ALERT','EMERGENCY'}
INPUTS={
    'function.json':'9fd0a54785bf554477f39a809c8e9b5cc897d756c7a8201065c5e9bd872dc071',
    'service.json':'7624357c91862a94507a4b57acd94afc089e03ceab3254a808c60fef2b90932a'}

def require(ok):
    if not ok: raise ValueError('REVISED_STARTUP_QUERY_FAILED')

def checked(path,sha):
    require(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd); require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid() and stat.S_IMODE(a.st_mode)==0o600 and 0<a.st_size<=CAP)
        with os.fdopen(fd,'rb',closefd=False) as f: raw=f.read(CAP+1)
        b=os.fstat(fd); require(len(raw)==a.st_size and hashlib.sha256(raw).hexdigest()==sha
            and all(getattr(a,k)==getattr(b,k) for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        return raw
    finally: os.close(fd)

def startup():
    raw=checked(PREVIOUS/'diagnostic.py',STARTUP_PIN)
    m=types.ModuleType('pinned_startup_query_helpers'); m.__file__=str(PREVIOUS/'diagnostic.py')
    exec(compile(raw,m.__file__,'exec'),m.__dict__)
    return m,raw

def revised_query(m,binding):
    value=m.query(binding); lines=value['filter'].splitlines()
    require(lines.count('severity>=ERROR')==1)
    value['filter']='\n'.join(line for line in lines if line!='severity>=ERROR')
    system='logName="'+m.LOG_NAMES[0]+'"'; require(value['filter'].count(system)==1)
    value['filter']=value['filter'].replace(system,'('+system+' AND (textPayload=~"'+SYSTEM_SIGNATURE+
        '" OR jsonPayload.message=~"'+SYSTEM_SIGNATURE+'"))')
    require(value['pageSize']==10 and set(value)=={'resourceNames','filter','orderBy','pageSize'})
    return value

def classifier(m,raw):
    require(hashlib.sha256(raw).hexdigest()==STARTUP_PIN)
    nodes=[n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name=='classify']
    require(len(nodes)==1)
    matches=[n for n in ast.walk(nodes[0]) if isinstance(n,ast.Compare)
        and ast.unparse(n)=="entry.get('severity') in {'ERROR', 'CRITICAL', 'ALERT', 'EMERGENCY'}"]
    require(len(matches)==1)
    matches[0].left=ast.parse("entry.get('severity', 'DEFAULT')",mode='eval').body
    matches[0].comparators=[ast.Set(elts=[ast.Constant(v) for v in sorted(SEVERITIES)])]
    ns=dict(m.__dict__)
    exec(compile(ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[])),'<lower-severity-startup-classifier>','exec'),ns)
    def verify(logs,binding):
        result=ns['classify'](logs,binding)
        for entry in logs.get('entries',[]):
            if entry['logName']==m.LOG_NAMES[0]:
                text=entry.get('textPayload',entry.get('jsonPayload',{}).get('message',''))
                require(type(text) is str and re.search(SYSTEM_SIGNATURE,text) is not None)
        return result
    return verify

def reader_class(base,m):
    class Reader(base.Reader):
        def query_once(self,binding):
            require(self.cli==4 and self.http==0 and self.token is not None)
            payload=m.canonical(revised_query(m,binding)); self.http+=1
            conn=http.client.HTTPSConnection('logging.googleapis.com',timeout=30,context=ssl.create_default_context())
            try:
                conn.request('POST','/v2/entries:list',body=payload,
                    headers={'Authorization':'Bearer '+self.token,'Content-Type':'application/json','Accept-Encoding':'identity'})
                response=conn.getresponse()
                require(type(response.status) is int and response.status==200
                        and response.getheader('Content-Encoding','identity')=='identity')
                raw=response.read(CAP+1); require(len(raw)<=CAP)
                return m.parse(raw)
            finally: conn.close()
    return Reader

def save(m,name,value):
    require(name in {'attempt.claim','binding.json','startup.json','result.json'})
    m.directory(ROOT); raw=m.canonical(value)+b'\n'; require(len(raw)<=CAP)
    fd=os.open(ROOT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        require(f.write(raw)==len(raw)); f.flush(); os.fsync(f.fileno())

def saved_binding(m):
    for path in (PARENT,PREVIOUS,m.PRIOR,m.CAPSULE,ROOT): m.directory(path)
    observed=m.parse(m.read(m.PRIOR/'observation.json',m.OBS_SHA))
    pins=m.parse(m.read(PREVIOUS/'input-pins.json'))
    require(type(pins) is dict and set(pins)=={'operationObservationSha256','patchAttemptSha256','preflightSha256'}
            and pins['operationObservationSha256']==m.OBS_SHA)
    patch=m.parse(m.read(m.CAPSULE/'patch-attempt.json',pins['patchAttemptSha256']))
    prepared=m.parse(m.read(m.CAPSULE/'preflight.json',pins['preflightSha256']))
    function=m.parse(m.read(PREVIOUS/'function.json',INPUTS['function.json']))
    service=m.parse(m.read(PREVIOUS/'service.json',INPUTS['service.json']))
    return m.bind(function,service,observed,m.window(patch,prepared,observed))

def main(argv=None):
    reader=None; stage='LOCAL'; status='STOP'; result=None; m=None
    try:
        args=sys.argv[1:] if argv is None else argv
        require(len(args)==2 and args[0]=='--sha256' and re.fullmatch('[0-9a-f]{64}',args[1]))
        require(Path(__file__)==ROOT/'diagnostic.py'); checked(ROOT/'diagnostic.py',args[1])
        m,raw=startup(); binding=saved_binding(m); classify=classifier(m,raw)
        base,backend,context=m.dependencies(); backend.ROOT=ROOT
        save(m,'attempt.claim',{'readOnly':True,'metadataGets':0,'retryAllowed':False})
        save(m,'binding.json',{'binding':binding,'inputPins':INPUTS,'querySha256':hashlib.sha256(m.canonical(revised_query(m,binding))).hexdigest()})
        reader=reader_class(base,m)(backend,context); stage='SESSION'; reader.session()
        stage='STARTUP_QUERY'; logs=reader.query_once(binding); save(m,'startup.json',logs)
        stage='CLASSIFY'; result=classify(logs,binding)
        result.update(cli=reader.cli,http=reader.http,metadataGets=0,
                      logResponseSha256=hashlib.sha256(m.canonical(logs)+b'\n').hexdigest())
        save(m,'result.json',result); status='READ_ONLY_REVISED_QUERY_COMPLETE'; stage='COMPLETE'
    except Exception:
        if m is not None:
            try: save(m,'result.json',{'status':'STOP','stage':stage,'retryAllowed':False,'releaseReady':False})
            except Exception: pass
    finally:
        if reader is not None: reader.token=None
    print('P8_REVOKE_REVISED_RESULT|'+status)
    print('P8_REVOKE_REVISED_STAGE|'+stage)
    if result is not None:
        for c in result['categories']: print('P8_REVOKE_REVISED_CATEGORY|'+c)
        for name in result['allowlistedMissingModules']: print('P8_REVOKE_REVISED_ALLOWLISTED_MODULE|'+name)
        print('P8_REVOKE_REVISED_ENTRIES='+str(result['entries']))
        print('P8_REVOKE_REVISED_MORE_AVAILABLE='+str(result['moreEntriesAvailable']))
    print('P8_REVOKE_REVISED_COUNTS|CLI='+str(reader.cli if reader else 0)+'|QUERY='+str(reader.http if reader else 0)+'|METADATA_GET=0')
    print('P8_REVOKE_REVISED_BOUNDARY changes=False retry=False raw_output=False release=False')
    return 0 if status=='READ_ONLY_REVISED_QUERY_COMPLETE' else 1

if __name__=='__main__': raise SystemExit(main())
