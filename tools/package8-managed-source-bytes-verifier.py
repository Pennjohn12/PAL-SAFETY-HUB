"""UNRUN: exact managed ZIP byte-SHA verification; never extract or execute."""
import hashlib
import http.client
import os
from pathlib import Path
import ssl
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
READER = ROOT/'provider-effective-313a3db/package8-corrected-readback.py'
PIN = (6287,'39c25856c7988cc54242ccaef2f582a3327e6e9877578d27ee4864f468e5adfd')
PREFIX = 'readonly-managed-source-bytes-6dcf5a2-'
ZIP_SHA = 'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6'
ZIP_SIZE = 154004
HOST = 'storage.googleapis.com'
PATH = ('/storage/v1/b/gcf-v2-sources-353920863212-us-central1'
        '/o/createEmployeeLinkPendingV1%2Ffunction-source.zip?generation=1792517980861774'
        '&fields=bucket,name,generation,size,md5Hash,contentType')
EXPECTED = {'bucket':'gcf-v2-sources-353920863212-us-central1',
            'name':'createEmployeeLinkPendingV1/function-source.zip','generation':'1792517980861774',
            'size':'154004','md5Hash':'e3UtszZC1GuaJ+8fw5CWAg==','contentType':'application/zip'}

CAP = 2097152
CONTENT_PATH = PATH.split('&fields=',1)[0] + '&alt=media'


def require(ok):
    if not ok: raise ValueError('SOURCE_DIAGNOSTIC_INVALID')


def candidate_metadata(value):
    require(type(value) is dict and set(value) == set(EXPECTED)
            and all(type(value[k]) is str and value[k] == v for k,v in EXPECTED.items()))
    return dict(value)


def verify_archive_bytes(raw):
    require(type(raw) is bytes and len(raw) == ZIP_SIZE and hashlib.sha256(raw).hexdigest() == ZIP_SHA)
    return {'bytes': ZIP_SIZE, 'sha256': ZIP_SHA}


def execute(base, flow, upload, transport):
    io = base.CloudIO(flow,upload,transport)
    result = {'status':'STOP','stage':'CLAIM','cliCommands':0,'httpRequests':0,
              'tokenRequested':False,'sourceContentsDownloaded':False,'retryAllowed':False,
              'preservationVerified':False,'package8Complete':False,'releaseReady':False,
              'sourceIntegrityReverified':False,'independentImageAttestationVerified':False,
              'builderEffectiveAccessVerified':False,'sourceReuseAuthorized':False,
              'nextFunctionAuthorized':False,'deploymentAuthorized':False,
              'sourceBytesRequestAttempted':False,'candidateArchiveSha256Verified':False,
              'archiveExtracted':False,'downloadedCodeExecuted':False}
    def save(name,value):
        require(name in ('attempt.claim','result.json')); base.directory(ROOT)
        raw = flow.plan.canonical(value)+b'\n'; require(len(raw)<=16384)
        fd = os.open(ROOT/(PREFIX+name),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:
            require(stream.write(raw)==len(raw)); stream.flush(); os.fsync(stream.fileno())
    def save_archive(raw):
        verify_archive_bytes(raw); base.directory(ROOT)
        fd=os.open(ROOT/(PREFIX+'source.zip'),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:
            require(stream.write(raw)==len(raw)); stream.flush(); os.fsync(stream.fileno())
        base.read_pinned(ROOT/(PREFIX+'source.zip'),ZIP_SIZE,ZIP_SHA)
    io.save = save
    commands = [
        [base.GCLOUD,'auth','list','--filter=status:ACTIVE','--format=value(account)','--project='+base.PROJECT],
        [base.GCLOUD,'config','list','--project='+base.PROJECT,'--account='+base.ACCOUNT,'--format=json'],
        [base.GCLOUD,'projects','describe',base.PROJECT,'--project='+base.PROJECT,'--account='+base.ACCOUNT,
         '--format=json(projectId,projectNumber,lifecycleState)'],
        [base.GCLOUD,'auth','print-access-token','--account='+base.ACCOUNT,'--project='+base.PROJECT],
    ]
    original_command = transport.command
    def command(args,cap):
        require(1<=io.cli<=4 and args==commands[io.cli-1] and 0<cap<=CAP)
        if io.cli==4: result['tokenRequested']=True
        return original_command(args,cap)
    transport.command = command
    connection = None
    try:
        require(not os.path.lexists(ROOT/(PREFIX+'source.zip')))
        io.claim({'readOnlyExactManagedArchiveSha256':True})
        require(io.cli==4 and io.token is not None)
        result['stage']='METADATA_GET'
        result['httpRequests']=1
        connection=http.client.HTTPSConnection(HOST,timeout=30,context=ssl.create_default_context())
        connection.request('GET',PATH,None,{'Authorization':'Bearer '+io.token,'Accept-Encoding':'identity'})
        response=connection.getresponse()
        require(type(response.status) is int and 100<=response.status<=599)
        result['httpStatus']=response.status
        if response.status!=200:
            result['status']={400:'HTTP_BAD_REQUEST',401:'HTTP_UNAUTHORIZED',403:'HTTP_FORBIDDEN',
                              404:'HTTP_NOT_FOUND',410:'HTTP_GONE'}.get(response.status,'HTTP_OTHER')
        else:
            result['stage']='METADATA_VALIDATE'
            require(response.getheader('Content-Encoding','identity')=='identity')
            raw=response.read(CAP+1); require(len(raw)<=CAP)
            value=upload.parse(raw)
            selected=candidate_metadata(value)
            result['candidateMetadataSha256']=flow.plan.digest(selected)
            connection.close()
            result['stage']='SOURCE_BYTES_GET'
            result['sourceBytesRequestAttempted']=True
            result['httpRequests']=2
            connection=http.client.HTTPSConnection(HOST,timeout=30,context=ssl.create_default_context())
            connection.request('GET',CONTENT_PATH,None,{'Authorization':'Bearer '+io.token,'Accept-Encoding':'identity'})
            response=connection.getresponse()
            require(type(response.status) is int and 100<=response.status<=599)
            result['sourceBytesHttpStatus']=response.status
            if response.status!=200:
                result['status']={400:'HTTP_BAD_REQUEST',401:'HTTP_UNAUTHORIZED',403:'HTTP_FORBIDDEN',
                                  404:'HTTP_NOT_FOUND',410:'HTTP_GONE'}.get(response.status,'HTTP_OTHER')
            else:
                result['stage']='SOURCE_BYTES_VERIFY'
                require(response.getheader('Content-Encoding','identity')=='identity')
                payload=response.read(ZIP_SIZE+1)
                result['sourceContentsDownloaded']=True
                verified=verify_archive_bytes(payload)
                result['stage']='ARCHIVE_EVIDENCE'
                save_archive(payload)
                result.update(status='EXACT_MANAGED_ARCHIVE_SHA256_MATCH',candidateArchiveSha256Verified=True,
                              verifiedArchiveBytes=verified['bytes'],verifiedArchiveSha256=verified['sha256'])
    except Exception:
        result['reason']='SOURCE_DIAGNOSTIC_CHECK_FAILED'
    finally:
        if connection is not None: connection.close()
        result['cliCommands']=io.cli
        io.token=None; transport.command=original_command
    try: save('result.json',result)
    except Exception: result={'status':'STOP','stage':'EVIDENCE','retryAllowed':False}
    print('P8_MANAGED_ARCHIVE_BYTES|'+flow.plan.canonical(result).decode('ascii'))
    return 0 if result['status']=='EXACT_MANAGED_ARCHIVE_SHA256_MATCH' else 1


def main(argv=None):
    try:
        require((sys.argv[1:] if argv is None else argv)==['--diagnose-once'])
        for path in (ROOT,READER.parent):
            s=path.lstat(); require(path.resolve(strict=True)==path and stat.S_ISDIR(s.st_mode)
                                  and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)
        require(READER.resolve(strict=True)==READER)
        fd=os.open(READER,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            a=os.fstat(fd); require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid()
                                   and stat.S_IMODE(a.st_mode)==0o600 and a.st_size==PIN[0])
            raw=os.read(fd,PIN[0]+1); b=os.fstat(fd)
            require((len(raw),hashlib.sha256(raw).hexdigest())==PIN and all(getattr(a,k)==getattr(b,k)
                for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        finally: os.close(fd)
        reader=types.ModuleType('p8_source_diagnostic_reader'); reader.__file__=str(READER)
        exec(compile(raw,str(READER),'exec'),reader.__dict__)
        base,flow,upload,transport,_=reader.load()
    except Exception:
        print('P8_MANAGED_ARCHIVE_BYTES_STOP|LOCAL'); return 1
    try: return execute(base,flow,upload,transport)
    except Exception:
        print('P8_MANAGED_ARCHIVE_BYTES_STOP|EXECUTION'); return 1


if __name__=='__main__': sys.exit(main())
