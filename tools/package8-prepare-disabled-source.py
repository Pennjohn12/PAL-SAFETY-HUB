"""Prepare frozen disabled source and dependencies; never deploy or read cloud data."""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile

ROOT=Path('/home/jvpanettiere/.pal-p8-disabled-source-22db636')
ARCHIVE=Path('/home/jvpanettiere/pal-p8-disabled-source-ed7ca0f-22db636.tgz')
READINESS=Path('/home/jvpanettiere/pal-p8-readiness-cli15281-22db636.py')
READINESS_SHA='8bbb55f325b61d540d0d7466ae2ff233ae2cb9452dab6b862f2fd38120f3fff8'
MANIFEST={'sourceCommit': 'ed7ca0fbda4a7fb7a259f77391be4419aa465330', 'archiveBytes': 42464, 'archiveSha256': 'f856be49a0b2f7fbaf86c10e541a9eeaa9a837887efdd68fd137fe8bd47cc3f9', 'files': [{'path': 'firebase.employee-link.staging.json', 'bytes': 216, 'sha256': '88374778b57c4bef3ad21b2022c2a11a8f28d286faa59211ad76ecc46c028e82'}, {'path': 'functions-employee-link/.env.pal-safety-hub-staging', 'bytes': 150, 'sha256': 'f4f412a580f7d681f1e3ef3d901c52967b3d85f5e11d11f40b2e72b72bc681c3'}, {'path': 'functions-employee-link/activation-mode.js', 'bytes': 271, 'sha256': '156b286eeefea0545a256f9c791359313e7b71c7a696419f80f61ea31bc20702'}, {'path': 'functions-employee-link/callable-error.js', 'bytes': 701, 'sha256': '53c212f40e2e7137f0d0fe14b6d7bf86a9b58e3f7000a7b3b4c1cddde199d2aa'}, {'path': 'functions-employee-link/employee-link-policy.js', 'bytes': 17440, 'sha256': '862d97740c33ac70e9ea61ed6b9e6ac8cd1d5dc98ee6f6413dae05bf2230c91c'}, {'path': 'functions-employee-link/employee-link-production-binding.js', 'bytes': 2432, 'sha256': 'd14aaaa1ef088f291869ff1f4781dedc51084404f2836ab0d2d8145f6be77bcb'}, {'path': 'functions-employee-link/employee-link-service.js', 'bytes': 5619, 'sha256': '5b40091b46eec34a4fd2da68a795af0540cd41755ba9b6bdbd17eccab6b46eec'}, {'path': 'functions-employee-link/employee-link-transaction-adapter.js', 'bytes': 21950, 'sha256': '2266e4a5b0a94908fde13f8586437021e9b9e69ea3d760eb9bd83484bdeece57'}, {'path': 'functions-employee-link/endpoint-handlers.js', 'bytes': 2916, 'sha256': '208793ce049bfa280f044ab3447bea97edfce2a48bfd6d3fd7e8d2decf83a352'}, {'path': 'functions-employee-link/guarded-dispatch.js', 'bytes': 623, 'sha256': '3b4794a18ea5a095ba5a274ebf23b168894ad6c8b63858116183828e62eddf00'}, {'path': 'functions-employee-link/index.js', 'bytes': 2034, 'sha256': '014408bab6931e2c3130b892e3f44cb174f85e3d04265a3bf49028126429d84e'}, {'path': 'functions-employee-link/package.json', 'bytes': 353, 'sha256': '3b4a250bd93bb5914bae98787c229db748282018f7965ea90935e0391936f4ff'}, {'path': 'functions-employee-link/pnpm-lock.yaml', 'bytes': 78960, 'sha256': '10bcff52da7570e704f7be23f209fdfd45e71cceae749f671050947497c82867'}, {'path': 'functions-employee-link/pnpm-workspace.yaml', 'bytes': 56, 'sha256': '1c615110e9dd38b2dcc9f786b8350668b761f94903cb2dd07d5c0e58debd6321'}]}
NAMES=('createEmployeeLinkPendingV1','approveEmployeeLinkV1','revokeEmployeeLinkV1','relinkEmployeeIdentityV1','resumeMyEmployeeLinkOperationV1','getMyLinkedEmployeeCenterV2','submitLinkedEmployeeFieldFormV2')

def sha(body):return hashlib.sha256(body).hexdigest()

def read_fixed(path,size,digest):
    if path.resolve(strict=True)!=path:raise ValueError('path')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid() or stat.S_IMODE(before.st_mode) not in (0o600,0o644) or before.st_size!=size:raise ValueError('metadata')
        with os.fdopen(fd,'rb',closefd=False) as stream:body=stream.read(size+1)
        after=os.fstat(fd)
        signature=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if signature(before)!=signature(after) or len(body)!=size or sha(body)!=digest:raise ValueError('bytes')
        return body
    finally:os.close(fd)

def source_payload(body):
    if len(body)!=MANIFEST['archiveBytes'] or sha(body)!=MANIFEST['archiveSha256']:raise ValueError('archive')
    expected={f['path']:f for f in MANIFEST['files']}
    values={}
    with tarfile.open(fileobj=io.BytesIO(body),mode='r:gz') as archive:
        members=archive.getmembers()
        if len(members)!=14 or {m.name for m in members}!=set(expected):raise ValueError('members')
        for member in members:
            item=expected[member.name]
            if not member.isfile() or member.pax_headers or member.mode!=0o600 or member.uid!=0 or member.gid!=0 or member.size!=item['bytes']:raise ValueError('member')
            value=archive.extractfile(member).read(item['bytes']+1)
            if len(value)!=item['bytes'] or sha(value)!=item['sha256']:raise ValueError('source')
            values[member.name]=value
    return values

def create_file(path,body):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:
        stream.write(body);stream.flush();os.fsync(stream.fileno())

def verify_source():
    observed=set()
    for directory,dirs,files in os.walk(ROOT/'source',followlinks=False):
        for name in list(dirs):
            path=Path(directory)/name
            if path.is_symlink():raise ValueError('source directory link')
            if path==ROOT/'source/functions-employee-link/node_modules':dirs.remove(name)
        for name in files:observed.add((Path(directory)/name).relative_to(ROOT/'source').as_posix())
    if observed!={item['path'] for item in MANIFEST['files']}:raise ValueError('extra/missing source')
    for item in MANIFEST['files']:
        path=ROOT/'source'/item['path']
        if stat.S_IMODE(path.lstat().st_mode)!=0o600:raise ValueError('source mode')
        read_fixed(path,item['bytes'],item['sha256'])

def environment(namespace):
    private=namespace['ROOT']
    return {'HOME':str(ROOT/'state/home'),'PATH':str(private/'tools/node/bin')+':'+str(private/'tools/bin')+':/usr/bin:/bin',
            'LANG':'C.UTF-8','CI':'1','NO_UPDATE_NOTIFIER':'1','FIREBASE_CLI_DISABLE_UPDATE_CHECK':'true',
            'XDG_CONFIG_HOME':str(ROOT/'state/config'),'XDG_CACHE_HOME':str(ROOT/'state/cache'),'TMPDIR':str(ROOT/'state/tmp'),
            'npm_config_registry':'https://registry.npmjs.org/','npm_config_userconfig':str(ROOT/'state/empty.npmrc'),
            'npm_config_ignore_scripts':'true','GCLOUD_PROJECT':'demo-pal-package8-prepare',
            'FIREBASE_CONFIG':'{"projectId":"demo-pal-package8-prepare"}',
            'PAL_EMPLOYEE_LINK_ACTIVATION_MODE':'disabled','PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT':'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'}

def command(args,seconds,env):
    with subprocess.Popen(['/usr/bin/timeout','--signal=TERM','--kill-after=5s',str(seconds)+'s',*args],cwd=ROOT/'source/functions-employee-link',env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as child:
        body=child.stdout.read(131073)
        if len(body)>131072:
            child.terminate();raise ValueError('output cap')
        code=child.wait(timeout=seconds+6)
        if code!=0:raise ValueError('command')
        return body

def discovery_script():
    # Synthetic direct callable invocation; no server, user credentials or data.
    return """'use strict';
const assert=require('node:assert/strict');
const functions=require('./index.js');
const names="""+json.dumps(sorted(NAMES))+""";
assert.deepEqual(Object.keys(functions).sort(),names);
(async()=>{
 for(const name of names){
  await assert.rejects(functions[name].run({data:{}}),e=>e.code==='unauthenticated');
  await assert.rejects(functions[name].run({auth:{uid:'synthetic-local-only'},data:{}}),e=>e.code==='failed-precondition'&&e.message==='Employee-link state is not eligible.');
 }
 console.log('P8_SOURCE_DISCOVERY_PASS');
})().catch(()=>{process.exitCode=1;});
"""

def main():
    stage='PRECHECK'
    try:
        os.umask(0o077)
        if ROOT.parent.resolve(strict=True)!=ROOT.parent or ROOT.parent.stat().st_uid!=os.getuid() or os.path.lexists(ROOT):raise ValueError('root')
        namespace={'__name__':'p8_source_prepare_definitions'}
        exec(compile(read_fixed(READINESS,14667,READINESS_SHA),'verified-readiness','exec'),namespace)
        namespace['verify_private']();namespace['verify_cli']()
        stage='ARCHIVE'
        values=source_payload(read_fixed(ARCHIVE,MANIFEST['archiveBytes'],MANIFEST['archiveSha256']))
        stage='CREATE'
        ROOT.mkdir(mode=0o700)
        create_file(ROOT/'STARTED',b'P8_DISABLED_SOURCE_PREP_STARTED\n')
        for name,value in values.items():
            path=ROOT/'source'/name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True);create_file(path,value)
        for name in ('home','config','cache','tmp','store'):(ROOT/'state'/name).mkdir(mode=0o700,parents=True,exist_ok=True)
        create_file(ROOT/'state/empty.npmrc',b'')
        verify_source()
        node=namespace['NODE'];pnpm=str(namespace['ROOT']/'tools/pnpm/bin/pnpm.mjs');env=environment(namespace)
        stage='DEPENDENCIES'
        output=command([node,pnpm,'install','--prod','--frozen-lockfile','--ignore-scripts','--store-dir',str(ROOT/'state/store')],300,env)
        create_file(ROOT/'state/install.log',output)
        verify_source()
        stage='AUDIT'
        audit=json.loads(command([node,pnpm,'audit','--prod','--json'],90,env))
        vulnerabilities=audit.get('metadata',{}).get('vulnerabilities')
        if not isinstance(vulnerabilities,dict) or not vulnerabilities or any(type(v) is not int or v!=0 for v in vulnerabilities.values()):raise ValueError('audit')
        create_file(ROOT/'state/audit.json',json.dumps(audit,sort_keys=True).encode()+b'\n')
        stage='DISCOVERY'
        if command([node,'-e',discovery_script()],45,env)!=b'P8_SOURCE_DISCOVERY_PASS\n':raise ValueError('discovery')
        verify_source();namespace['verify_private']();namespace['verify_cli']()
        create_file(ROOT/'RESULT',b'P8_DISABLED_SOURCE_PREP_PASS\n')
        print('P8_DISABLED_SOURCE_PREP_PASS')
        print('P8_DISABLED_SOURCE_ARCHIVE_SHA='+MANIFEST['archiveSha256'])
        return 0
    except Exception:
        print('P8_DISABLED_SOURCE_PREP_STOP|'+stage)
        return 1

if __name__=='__main__':raise SystemExit(main())
