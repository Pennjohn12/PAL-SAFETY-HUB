"""Proposed once-only disabled Staging deployment. NOT approved by this file.

Requires independent exact review and John's specific deployment/public-Invoker
approval before invocation. No rollback, cleanup, force or retry is implemented.
"""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import urllib.error
import urllib.request

HOME = Path('/home/jvpanettiere')
ROOT = HOME / '.pal-p8-disabled-execute-readinessfix'
PROJECT = 'pal-safety-hub-staging'
PINS = {
    'prepare': ('pal-p8-prepare-disabled-source-22db636.py', 10164, 'efeed6f8a0147fab027b6921903d3a7061296276ada0d11a1e878d79a0ac7455'),
    'readiness': ('pal-p8-readiness-cli15281-22db636.py', 14667, '8bbb55f325b61d540d0d7466ae2ff233ae2cb9452dab6b862f2fd38120f3fff8'),
    'refresh': ('pal-p8-refresh-73daf91-package8-protected-refresh.py', 7679, '9ce171b5ed65891cb4a4b9a1e8655c8bd6216eaac23a243009d01b80c67f79f5'),
    'postcheck': ('pal-p8-disabled-postcheck-readinessfix.py', 7453, '9f2dbfb141459b55978e8ec8a21971bea5ea3d64e08eb52ec7363828535fe666'),
}


def read_file(path, cap):
    if path.resolve(strict=True) != path:
        raise ValueError('path')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or stat.S_IMODE(before.st_mode) not in (0o600, 0o644) or before.st_size > cap:
            raise ValueError('metadata')
        data = os.read(fd, cap + 1)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    attrs = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if len(data) != before.st_size or any(getattr(before,k) != getattr(after,k) for k in attrs):
        raise ValueError('changed file')
    return data


def definitions(kind):
    name, size, digest = PINS[kind]
    data = read_file(HOME / name, size)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError('source pin')
    namespace = {'__name__':'p8_verified_definitions'}
    exec(compile(data, kind, 'exec'), namespace)
    return namespace


def record(name, value):
    data = value if isinstance(value, bytes) else (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()
    fd = os.open(ROOT / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())


def now():
    return datetime.now(timezone.utc).isoformat().replace('+00:00','Z')


def command(args, seconds, env, cap=4194304):
    with subprocess.Popen(['/usr/bin/timeout','--signal=TERM','--kill-after=5s',str(seconds)+'s',*args],
                          cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        data = child.stdout.read(cap + 1)
        if len(data) > cap:
            child.terminate()
            raise ValueError('log cap')
        return child.wait(timeout=seconds+10), data


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError('redirect')


def get_json(opener, url, token, allow_missing=False):
    if not re.fullmatch(r'https://(?:cloudfunctions|run)\.googleapis\.com/v2/projects/(?:pal-safety-hub-staging|353920863212)/locations/us-central1/(?:functions|services)/[A-Za-z0-9_-]+(?::getIamPolicy)?', url):
        raise ValueError('API scope')
    request = urllib.request.Request(url, headers={'Authorization':'Bearer '+token,'Accept-Encoding':'identity'}, method='GET')
    try:
        with opener.open(request, timeout=20) as response:
            if response.status != 200 or response.geturl() != url or response.headers.get('Content-Encoding','identity') != 'identity':
                raise ValueError('response')
            data = response.read(2097153)
    except urllib.error.HTTPError as error:
        if allow_missing and error.code == 404:
            return None
        raise
    if len(data) > 2097152:
        raise ValueError('response cap')
    value = json.loads(data)
    if not isinstance(value,dict):
        raise ValueError('response shape')
    return value


def access_token(readiness):
    raw = readiness['run'](['auth','print-access-token','--account='+readiness['ACCOUNT']],4096)
    if not re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,4095}\n',raw):
        raise ValueError('token')
    return raw[:-1].decode('ascii')


def verify_readiness_output(output):
    lines=output.decode('ascii').splitlines()
    worker='353920863212-compute@developer.gserviceaccount.com'
    expected=['P8_PRIVATE_READINESS_PASS','P8_BUILD_DEFAULT|'+worker,'P8_EXISTING_P7_BUILD|'+worker]
    roles={'FUNCTIONS':'cloudfunctions.standardServiceAgent','RUN':'run.serviceAgent','BUILD':'cloudbuild.serviceAgent',
           'ARTIFACT':'artifactregistry.serviceAgent','DEPLOYER':'owner','DEFAULT_WORKER':'editor'}
    expected += ['P8_PLATFORM_ROLES|'+label+'|1|roles/'+role+':NONE' for label,role in roles.items()]
    if any(lines.count(line)!=1 for line in expected):
        raise ValueError('readiness identity/roles')


def existing_preflight(refresh):
    root = refresh['ROOT']
    if read_file(root/'RESULT',128) != b'P8_PROTECTED_REFRESH_PASS\n':
        raise ValueError('refresh result')
    age = datetime.now(timezone.utc).timestamp() - (root/'STARTED').stat().st_mtime
    if not 0 <= age <= 7200:
        raise ValueError('stale refresh')
    original = {name:refresh['read_pin'](refresh['UPLOAD']/(refresh['UPLOAD_PREFIX']+name),*pin) for name,pin in refresh['PINS'].items()}
    _, parser = refresh['retained_sources'](original['package8-staging-readonly-inventory-v10.sh'],original['package8-inventory-output-parser-v10.sh'])
    if read_file(root/'parser.sh',len(parser)) != parser:
        raise ValueError('parser integrity')
    rc, output = refresh['run'](['/bin/bash','--noprofile','--norc',str(root/'parser.sh'),str(root/'inventory.stdout')],15)
    if rc or output != b'P8_INVENTORY_PARSE_PASS\n':
        raise ValueError('inventory evidence')
    refresh['match_inventory'](read_file(root/'inventory.stdout',65536))
    if read_file(root/'RULES.stdout',128) != b'P8_ACTIVE_RULES_BASELINE_PASS\n':
        raise ValueError('rules evidence')
    refresh['match_hosting_release'](read_file(root/'HOSTING_RELEASE.stdout',1024))
    expected = ''.join(f'P8_HOSTING_{i}|HTTP_200|HTML|BYTES_518544|SHA_458e83113123394d2a9eb5d31ff726c5807a7e2cf534dc2fe67ce244aa669c91\n' for i in (1,2)) + 'P8_HOSTING_BYTES_PASS\n'
    if read_file(root/'HOSTING_BYTES.stdout',1024) != expected.encode():
        raise ValueError('Hosting byte evidence')


def post_inventory_source(shell, functions, runs):
    """Keep original raw lists; exclude only the seven verified new identities.

    Remaining metadata must reproduce the complete pre-deployment manifest.
    The helper's zero-count lines describe this protected projection only.
    """
    text = shell.decode()
    pivot = 'canonicalize FUNCTIONS "$INVENTORY_ROOT/functions.json"'
    if text.count(pivot) != 1 or len(functions) != 7 or len(runs) != 7:
        raise ValueError('post projection scope')
    names = [f['name'] for f in functions]
    services = [r['name'].rsplit('/',1)[1] for r in runs]
    revisions = [r['latestReadyRevision'].rsplit('/',1)[1] for r in runs]
    prefix, suffix = text.split(pivot,1)
    suffix = pivot + suffix
    filters = [
        ('functions', names, 'map(select(.name as $n | $ids | index($n) | not))'),
        ('run-services', services, 'map(select(((.metadata.labels."cloud.googleapis.com/location" == "us-central1") and (.metadata.name as $n | $ids | index($n) != null)) | not))'),
        ('run-revisions', revisions, 'map(select(((.metadata.labels."cloud.googleapis.com/location" == "us-central1") and (.metadata.name as $n | $ids | index($n) != null)) | not))'),
    ]
    insert = ''
    for filename, ids, predicate in filters:
        if len(set(ids)) != 7 or any(not re.fullmatch(r'[A-Za-z0-9_/-]+', name) for name in ids):
            raise ValueError('projection identifiers')
        insert += 'jq --argjson ids \'' + json.dumps(ids,separators=(',',':')) + "' '" + predicate + "' \"$INVENTORY_ROOT/" + filename + '.json" >"$INVENTORY_ROOT/' + filename + '-protected.json" || fail POST_PROJECTION\n'
        suffix = suffix.replace('$INVENTORY_ROOT/'+filename+'.json','$INVENTORY_ROOT/'+filename+'-protected.json')
    return (prefix + insert + suffix).encode()


def main():
    stage = 'APPROVAL_ARGUMENT'; created = False; token = None
    try:
        if sys.argv[1:] != ['--approved-seven-disabled-staging']:
            raise ValueError('explicit invocation')
        stage = 'SOURCES'
        prepare, readiness, refresh, check = (definitions(k) for k in ('prepare','readiness','refresh','postcheck'))
        readiness['verify_private'](); readiness['verify_cli'](); prepare['verify_source']()
        if read_file(prepare['ROOT']/'RESULT',128) != b'P8_DISABLED_SOURCE_PREP_PASS\n':
            raise ValueError('prepared source')
        existing_preflight(refresh)
        os.umask(0o077); ROOT.mkdir(mode=0o700); created = True
        record('STARTED', {'at':now(),'project':PROJECT,'sourceArchiveSha256':prepare['MANIFEST']['archiveSha256']})
        env = readiness['private_environment']()
        env['PATH'] = str(Path(readiness['NODE']).parent) + ':' + env['PATH']
        stage = 'READINESS'
        rc, output = command(['/usr/bin/python3.12','-I','-B',str(HOME/PINS['readiness'][0])],330,env,65536)
        record('readiness.log',output)
        if rc or not output.endswith(b'P8_PRIVATE_READINESS_PASS\n'):
            raise ValueError('readiness')
        verify_readiness_output(output)
        stage = 'ABSENCE'
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        token = access_token(readiness)
        for name in check['NAMES']:
            for host,kind,identifier in [('cloudfunctions','functions',name),('run','services',name.lower())]:
                if get_json(opener,f'https://{host}.googleapis.com/v2/projects/{PROJECT}/locations/us-central1/{kind}/{identifier}',token,True) is not None:
                    raise ValueError('preexisting resource')
        token = None
        record('preflight.json', {'project':PROJECT,'region':'us-central1','sourceArchiveSha256':prepare['MANIFEST']['archiveSha256'],
                                 'observedAt':now(),'p8Functions':[],'p8RunServices':[],'protectedBaselinesMatch':True,'readinessPassed':True,
                                 'billingDisposition':'fresh-reviewed-project-costs'})
        readiness['verify_private']();readiness['verify_cli']();prepare['verify_source']()
        stage = 'DEPLOY'; started = now(); record('deploy-start.json',{'at':started})
        args = [readiness['NODE'],readiness['FIREBASE'],'deploy','--only','functions:employee-link-v1','--project',PROJECT,
                '--config',str(prepare['ROOT']/'source/firebase.employee-link.staging.json'),'--non-interactive']
        rc, output = command(args,1800,env)
        record('deploy.log',output);record('deploy-exit.json',{'exit':rc,'at':now()})
        stage = 'READBACK'; token = access_token(readiness); functions=[];runs=[];policies=[]
        for name in check['NAMES']:
            function=get_json(opener,f'https://cloudfunctions.googleapis.com/v2/projects/{PROJECT}/locations/us-central1/functions/{name}',token,True)
            record(name+'-function.json',function)
            functions.append(function)
            bound=(function or {}).get('serviceConfig',{}).get('service')
            allowed={f'projects/{project}/locations/us-central1/services/{name.lower()}' for project in (PROJECT,'353920863212')}
            if bound not in allowed:bound=f'projects/{PROJECT}/locations/us-central1/services/{name.lower()}'
            run=get_json(opener,'https://run.googleapis.com/v2/'+bound,token,True)
            policy=get_json(opener,'https://run.googleapis.com/v2/'+bound+':getIamPolicy',token) if run is not None else None
            record(name+'-run.json',run);record(name+'-iam.json',policy)
            runs.append(run);policies.append(policy)
        token=None;completed=now()
        if rc or any(value is None for value in functions+runs+policies):raise ValueError('partial deployment')
        for name,function,run,policy in zip(check['NAMES'],functions,runs,policies):
            check['verify_run'](name,run,function);check['verify_invoker'](policy)
        identities=[check['creation_identity'](name,f,r,started,completed) for name,f,r in zip(check['NAMES'],functions,runs)]
        record('creation-receipt.json',{'project':PROJECT,'sourceArchiveSha256':prepare['MANIFEST']['archiveSha256'],
                                       'startedAt':started,'completedAt':completed,'created':identities})
        stage='ANONYMOUS'
        for name in check['NAMES']:
            url=f'https://us-central1-{PROJECT}.cloudfunctions.net/{name}'
            request=urllib.request.Request(url,data=b'{"data":{}}',headers={'Content-Type':'application/json','Accept-Encoding':'identity'},method='POST')
            try:response=opener.open(request,timeout=20)
            except urllib.error.HTTPError as error:response=error
            with response:
                status=response.code;data=response.read(8193)
                if response.geturl()!=url or len(data)>8192:raise ValueError('probe')
            body=json.loads(data);check['verify_anonymous'](status,body)
            record(name+'-anonymous.json',{'status':status,'body':body})
        stage='PROTECTED_POSTCHECK'
        refresh['ROOT']=ROOT/'protected-post';refresh['INVENTORY']=refresh['ROOT']/'inventory'
        original_transform=refresh['retained_sources']
        def transform(source,parser):
            shell,parser=original_transform(source,parser)
            return post_inventory_source(shell,functions,runs),parser
        refresh['retained_sources']=transform
        if refresh['main']()!=0:raise ValueError('protected postcheck')
        readiness['verify_private']();readiness['verify_cli']();prepare['verify_source']()
        record('RESULT',b'P8_DISABLED_DEPLOY_PASS\n');print('P8_DISABLED_DEPLOY_PASS');return 0
    except Exception:
        if created:
            try:record('RESULT',('P8_DISABLED_DEPLOY_STOP|'+stage+'\n').encode())
            except Exception:pass
        print('P8_DISABLED_DEPLOY_STOP|'+stage);return 1
    finally:
        token=None


if __name__=='__main__':
    sys.exit(main())
