"""UNRUN: one separately approved service-metadata GET; fixed categories only.

No configuration verification credit, mutation, raw response persistence or retry.
Reuse the already reviewed four-command session check and GET transport contract.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import ssl
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
HERE = ROOT/'scaling-shape-session-a5f7989'
READER = ROOT/'provider-scaling-d1bacf1/package8-corrected-readback.py'
READER_PIN = (6287, '39c25856c7988cc54242ccaef2f582a3327e6e9877578d27ee4864f468e5adfd')
PREFIX = 'readonly-scaling-shape-session-a5f7989-'
SERVICE = 'projects/pal-safety-hub-staging/locations/us-central1/services/createemployeelinkpendingv1'
NUMBER_SERVICE = SERVICE.replace('pal-safety-hub-staging', '353920863212')
HOST = 'run.googleapis.com'
API_PATH = '/v2/'+SERVICE
CAP = 2097152
COUNTS = ('minInstanceCount', 'maxInstanceCount', 'manualInstanceCount')
MODES = {'AUTOMATIC':'AUTOMATIC', 'MANUAL':'MANUAL', 'SCALING_MODE_UNSPECIFIED':'UNSPECIFIED'}
STATUS = 'SCALING_SHAPE_METADATA_ONLY'


def require(ok):
    if not ok: raise ValueError('SHAPE_INVALID')


def directory(path):
    require(path.resolve(strict=True) == path)
    item = path.lstat()
    require(stat.S_ISDIR(item.st_mode) and item.st_uid == os.getuid()
            and stat.S_IMODE(item.st_mode) == 0o700)


def read_private(path, cap):
    require(path.resolve(strict=True) == path)
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a = os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_uid == os.getuid()
                and stat.S_IMODE(a.st_mode) == 0o600 and 0 < a.st_size <= cap)
        raw = os.read(fd, cap+1); b = os.fstat(fd)
        require(len(raw) == a.st_size and all(getattr(a,k) == getattr(b,k) for k in
                ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        return raw
    finally:
        os.close(fd)


def load():
    require(Path(__file__) == HERE/'package8-scaling-shape-readback.py')
    directory(ROOT); directory(HERE); directory(READER.parent)
    require({p.name for p in HERE.iterdir()} == {'package8-scaling-shape-readback.py'})
    require(not any(os.path.lexists(ROOT/(PREFIX+name)) for name in ('attempt.claim','result.json')))
    read_private(Path(__file__), 65536)  # external transfer gate pins this runner
    raw = read_private(READER, READER_PIN[0])
    require((len(raw),hashlib.sha256(raw).hexdigest()) == READER_PIN)
    reader = types.ModuleType('pinned_readback'); reader.__file__ = str(READER)
    exec(compile(raw,str(READER),'exec'),reader.__dict__)
    # Definitions/pins/local source checks only; no execute/main/collector call.
    return reader.load()


def count_category(value):
    if type(value) is not int: return 'INVALID_TYPE'
    if value < 0: return 'NEGATIVE'
    if value == 0: return 'ZERO'
    if value == 1: return 'ONE'
    return 'OTHER_NONNEGATIVE'


def scaling_shape(parent, key, service=False):
    if key not in parent: return {'shape':'ABSENT'}
    value = parent[key]
    if type(value) is not dict: return {'shape':'INVALID_TYPE'}
    keys = set(COUNTS if service else COUNTS[:2])
    if service: keys.add('scalingMode')
    result = {'shape':'EMPTY' if not value else 'OBJECT',
              'unknownFieldsPresent':bool(set(value)-keys)}
    for name in COUNTS if service else COUNTS[:2]:
        result[name] = count_category(value[name]) if name in value else 'ABSENT'
    if service:
        mode = value.get('scalingMode')
        result['scalingMode'] = ('ABSENT' if 'scalingMode' not in value else
            MODES.get(mode,'OTHER_STRING') if type(mode) is str else 'INVALID_TYPE')
    return result


def summarize(value):
    require(type(value) is dict and value.get('name') in (SERVICE,NUMBER_SERVICE))
    result = {'serviceScaling':scaling_shape(value,'scaling',True)}
    template = value.get('template')
    result['templateShape'] = 'OBJECT' if type(template) is dict else 'INVALID_TYPE'
    if type(template) is dict:
        result['revisionScaling'] = scaling_shape(template,'scaling')
        result['revisionConcurrency'] = (count_category(template['maxInstanceRequestConcurrency'])
            if 'maxInstanceRequestConcurrency' in template else 'ABSENT')
    return result


def parse_metadata(raw):
    # Duplicate JSON keys must not silently select one scaling/name value.
    def pairs(items):
        result = {}
        for key,value in items:
            require(key not in result); result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError('SHAPE_INVALID')))


def execute(base, flow, upload, transport, payload):
    record = {'status':'STOP','stage':'CLAIM','http':[], 'retryAllowed':False,
              'buildPerformed':False,'releaseReady':False,'package8Complete':False,
              'independentImageAttestationVerified':False,'deploymentChainVerified':False}
    io = base.CloudIO(flow,upload,transport)
    def save(name,value):
        require(name in ('attempt.claim','result.json')); directory(ROOT)
        raw = flow.plan.canonical(value)+b'\n'; require(len(raw) <= 8192)
        fd = os.open(ROOT/(PREFIX+name),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:
            require(stream.write(raw) == len(raw)); stream.flush(); os.fsync(stream.fileno())
    io.save = save
    original_api = io.api
    def api(host,path,body=None,method='GET'):
        require(host == HOST and path == API_PATH and method == 'GET' and body is None and io.http == 0)
        return original_api(host,path,body,method)
    io.api = api
    def http_once(host,path,body,headers,method):
        require(host == HOST and path == API_PATH and method == 'GET' and body is None
                and io.http == 1 and len(record['http']) == 0)
        item = {'stage':'RUN_SERVICE','httpStatus':None}; record['http'].append(item)
        connection = http.client.HTTPSConnection(HOST,timeout=30,context=ssl.create_default_context())
        try:
            connection.request('GET',API_PATH,None,headers)
            response = connection.getresponse(); item['httpStatus'] = response.status
            require(response.status == 200)
            raw = response.read(CAP+1); require(len(raw) <= CAP)
            # Validate duplicate/nonfinite JSON before inherited parse sees it.
            parse_metadata(raw)
            return {},raw
        finally:
            connection.close()
    old_http = upload.http_once; upload.http_once = http_once
    try:
        io.claim({'readOnlyScalingShape':True,'maximumMetadataGets':1})
        record['stage'] = 'SERVICE_READ'
        service = io.api(HOST,API_PATH)
        record['stage'] = 'SUMMARY'
        record.update(summary=summarize(service),status=STATUS)
    except Exception:
        record['reason'] = {'CLAIM':'SESSION_OR_CLAIM','SERVICE_READ':'SERVICE_READ_FAILED',
                            'SUMMARY':'SUMMARY_INVALID'}.get(record['stage'],'INTERNAL')
    finally:
        record['cli'] = io.cli; record['httpGets'] = io.http
        io.token = None; upload.http_once = old_http
    try: save('result.json',record)
    except Exception:
        record = {'status':'STOP','stage':'EVIDENCE','retryAllowed':False,'releaseReady':False}
    print('P8_SCALING_SHAPE|'+flow.plan.canonical(record).decode('ascii'))
    return 0 if record['status'] == STATUS else 1


def main(argv=None):
    try:
        require((sys.argv[1:] if argv is None else argv) == ['--inspect-once'])
        args = load()
    except Exception:
        print('P8_SCALING_SHAPE_STOP|LOCAL'); return 1
    return execute(*args)


if __name__ == '__main__': sys.exit(main())
