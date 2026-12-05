"""Generated/pinned capsule bootstrap. Verification mode uses no credentials.

An update additionally requires separately approved exact command and decision
file. The transfer never creates that file or invokes this bootstrap itself.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902/next-disabled-approve-5e40012-v2')
PARENT=ROOT.parent
DEPENDENCIES_SHA='DEPENDENCIES_SHA_PLACEHOLDER'
ARCHIVE=PARENT/'readonly-managed-source-bytes-6dcf5a2-source.zip'
ARCHIVE_PIN=(154004,'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6')
BYTE_RECEIPT=PARENT/'readonly-managed-source-bytes-6dcf5a2-result.json'
RECEIPT_PIN=RECEIPT_PIN_PLACEHOLDER
RECEIPT_DIGEST='937a3f6fbf93f9e98c1b35d46d11daa5f0f70031e46e7d69ee27edb4f6d02ac2'


def require(ok):
    if not ok: raise ValueError('NEXT_BOOTSTRAP_CHECK_FAILED')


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


def checked(path,pin):
    require(path.resolve(strict=True)==path and type(pin) in (tuple,list) and len(pin)==2
            and type(pin[0]) is int and 0<pin[0]<=1048576 and re.fullmatch('[0-9a-f]{64}',pin[1]))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid() and stat.S_IMODE(a.st_mode)==0o600 and a.st_size==pin[0])
        with os.fdopen(fd,'rb',closefd=False) as stream: raw=stream.read(pin[0]+1)
        b=os.fstat(fd)
        require((len(raw),hashlib.sha256(raw).hexdigest())==(pin[0],pin[1])
                and all(getattr(a,k)==getattr(b,k) for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        return raw
    finally: os.close(fd)


def inventory(expected,extra=()):
    require(type(expected) is dict)
    names=set(expected)|{'dependencies.json','bootstrap.py'}|set(extra)
    require(all(type(n) is str and n and '\\' not in n and ':' not in n
                and all(p not in ('','.','..') for p in n.split('/')) for n in names))
    dirs={parent.as_posix() for name in names for parent in Path(name).parents if parent.as_posix()!='.'}
    seen=set()
    for parent,children,files in os.walk(ROOT,followlinks=False):
        directory(Path(parent))
        for child in children:
            path=Path(parent)/child; require(path.relative_to(ROOT).as_posix() in dirs); directory(path)
        for name in files:
            path=Path(parent)/name; require(path.relative_to(ROOT).as_posix() in names)
            seen.add(path.relative_to(ROOT).as_posix())
    require(seen==names)


def load(bootstrap_sha,decision_sha=None):
    require(type(bootstrap_sha) is str and re.fullmatch('[0-9a-f]{64}',bootstrap_sha))
    require(Path(__file__)==ROOT/'bootstrap.py')
    directory(PARENT); directory(ROOT)
    self_size=(ROOT/'bootstrap.py').lstat().st_size
    checked(ROOT/'bootstrap.py',(self_size,bootstrap_sha))
    manifest_size=(ROOT/'dependencies.json').lstat().st_size
    expected=parse(checked(ROOT/'dependencies.json',(manifest_size,DEPENDENCIES_SHA)))
    require(type(expected) is dict and 1<=len(expected)<=40)
    inventory(expected,('decision.json',) if decision_sha is not None else ())
    raw={name:checked(ROOT/name,pin) for name,pin in expected.items()}
    for name,content in raw.items():
        if name.endswith('.py'): compile(content,name,'exec')
    payload=checked(ARCHIVE,ARCHIVE_PIN)
    receipt=parse(checked(BYTE_RECEIPT,RECEIPT_PIN))
    require(hashlib.sha256(canonical(receipt)).hexdigest()==RECEIPT_DIGEST)
    decision=None
    if decision_sha is not None:
        require(re.fullmatch('[0-9a-f]{64}',decision_sha))
        decision_size=(ROOT/'decision.json').lstat().st_size
        decision=parse(checked(ROOT/'decision.json',(decision_size,decision_sha)))
    return raw,payload,receipt,decision,len(expected)


def runtime(raw):
    # Verification-only mode never calls this: all modules are compiled but
    # no dependency definition or source ZIP member executes in that mode.
    def definitions(name):
        key='tools/'+name; require(key in raw)
        result=types.ModuleType(name); result.__file__=str(ROOT/key)
        exec(compile(raw[key],str(ROOT/key),'exec'),result.__dict__); return result
    flow=definitions('package8-next-disabled-flow.py')
    adapter=definitions('package8-next-disabled-cloud-adapter.py')
    base=definitions('package8-sdk14-first-update-run.py')
    upload=definitions('package8-sdk14-source-upload.py')
    transport=definitions('package8-disabled-readback-diagnostic.py'); transport.ROOT=PARENT
    require(adapter.EVIDENCE==ROOT and adapter.ARCHIVE==ARCHIVE and flow.integration.NEXT=='approveEmployeeLinkV1')
    return base,flow,upload,transport,adapter


def main(argv=None):
    args=sys.argv[1:] if argv is None else argv
    io=None
    try:
        require(type(args) is list and (len(args)==3 and args[0]=='--verify-capsule-only'
                or len(args)==5 and args[0]=='--update-approved-next-once') and args[1]=='--bootstrap-sha256')
        update=args[0]=='--update-approved-next-once'
        if update: require(args[3]=='--decision-sha256')
        raw,payload,receipt,decision,count=load(args[2],args[4] if update else None)
        if not update:
            print('P8_NEXT_CAPSULE_VERIFIED credentials=False source_executed=False build=False dependencies='+str(count))
            return 0
        base,flow,upload,transport,adapter=runtime(raw)
        io=adapter.Adapter(base,flow,upload,transport,decision)
        result=flow.Once().run(io,payload,receipt)
        # Never emit the full API/operation/body/evidence record here.
        status='PASS_PENDING_REVIEW' if result.get('status')=='LOCAL_NEXT_DISABLED_FLOW_MATCH' else 'STOP'
        print('P8_NEXT_DISABLED_RESULT|'+status+'|CLI='+str(io.cli)+'|HTTP='+str(io.http)+'|PATCH='+str(io.patch_attempts))
        phase=result.get('phase','RECEIPT')
        phases={'CLAIM','PREFLIGHT','FINAL_TARGET_SOURCE','PATCH','POLL','OPERATION_RESULT','READBACK','POSTCHECK','PRESERVATION','RECEIPT','ALREADY_USED'}
        routes={'LOCAL','target','patch','run','source','uploadIam','managedIam','poll','privatePolicy','build','revision','managedCopy'}
        print('P8_NEXT_DISABLED_PHASE|'+(phase if type(phase) is str and phase in phases else 'LOCAL'))
        print('P8_NEXT_DISABLED_ROUTE|'+(io.last_route if type(io.last_route) is str and io.last_route in routes else 'LOCAL'))
        code=io.last_http_status
        print('P8_NEXT_DISABLED_HTTP_STATUS|'+(str(code) if type(code) is int and 100<=code<=599 else 'NONE'))
        print('P8_NEXT_DISABLED_RELEASE_BLOCKED retry=False preserve=True')
        return 0 if status=='PASS_PENDING_REVIEW' else 1
    except Exception:
        print('P8_NEXT_BOOTSTRAP_STOP preserve=True retry=False'); return 1
    finally:
        if io is not None: io.clear_token()


if __name__=='__main__': sys.exit(main())
