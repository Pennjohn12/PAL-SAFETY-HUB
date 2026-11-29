"""Pure local corrected-source request validator. No cloud executor or authority."""
import copy
import hashlib
import json
from pathlib import Path
import types

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TARGET_SHA = '977f2e3e765477fe2d128b12692c68e2202f4796673f328e67905bf7840f22a9'
ZIP_SHA = 'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6'
MANIFEST_SHA = '8203b662c95af5513f6f2c6085730929367f47a75290e203ee3df3a0467660c1'
SOURCE = {'bucket':'gcf-v2-uploads-353920863212.us-central1.cloudfunctions.appspot.com',
          'object':'bc7c6a68-37be-4942-9a81-ff71e787d6c7.zip','generation':'1792497439828624'}
FUNCTION = 'projects/pal-safety-hub-staging/locations/us-central1/functions/createEmployeeLinkPendingV1'
CONFIG = '{"projectId":"pal-safety-hub-staging"}'
CONFIG_SHA = hashlib.sha256(CONFIG.encode('ascii')).hexdigest()
SELECTED = ('name','environment','state','createTime','updateTime','buildConfig','serviceConfig','labels')


def require(ok, reason):
    if not ok: raise ValueError(reason)


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')).hexdigest()


def pinned(name, sha):
    path = HERE / name; raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == sha, 'DEPENDENCY_PIN')
    module = types.ModuleType(name); module.__file__ = str(path)
    exec(compile(raw,str(path),'exec'),module.__dict__)
    return module


init = pinned('package8-sdk14-runtime-initialization.py','f4e102269309089509b8118bebdbae8823e1966752b2bce02ced4ca8f8a3cee1')
checker = pinned('package8-sdk14-upload-check.py','c4ccb2e31b1461a9c2f54c9a5c789c9489db58e3a6c51d50916d11219979d450')


def members():
    raw = (ROOT/'output/package8-script-policy-3139c79/manifest.json').read_bytes()
    require(hashlib.sha256(raw).hexdigest() == MANIFEST_SHA,'MANIFEST_PIN')
    value = json.loads(raw)
    require(value['zipSha256'] == ZIP_SHA and value['zipBytes'] == 154004
            and value['changedMembers'] == ['pnpm-workspace.yaml'],'MANIFEST_SCOPE')
    result = {item['path']:(item['bytes'],item['sha256']) for item in value['members']}
    require(len(result) == len(value['members']) == 17,'MEMBERS')
    return result


checker.reviewed_members = members


def content(payload):
    require(type(payload) is bytes and len(payload) == 154004
            and hashlib.sha256(payload).hexdigest() == ZIP_SHA,'SOURCE_ZIP')
    result = checker.verify_endpoint_hash(payload,CONFIG,CONFIG_SHA)
    # Retained ZIP validator's historical archive identity is not this payload.
    del result['reviewedSourceArchiveSha256']
    result['reviewedSourceZipSha256'] = ZIP_SHA
    return result


def make_request(before, payload):
    require(type(before) is dict and before.get('name') == FUNCTION,'FUNCTION')
    require(digest({k:before.get(k) for k in SELECTED}) == TARGET_SHA,'TARGET_DRIFT')
    require(before.get('state') == 'UNKNOWN' and before.get('environment') == 'GEN_2','TARGET_STATE')
    cfg = before.get('buildConfig'); labels = before.get('labels')
    require(type(cfg) is dict and cfg.get('runtime') == 'nodejs22'
            and cfg.get('entryPoint') == 'createEmployeeLinkPendingV1'
            and cfg.get('environmentVariables') == {'GOOGLE_NODE_RUN_SCRIPTS':''},'BUILD_CONFIG')
    require(type(labels) is dict and labels.get('firebase-functions-codebase') == 'employee-link-v1'
            and labels.get('deployment-tool') == 'cli-firebase'
            and labels.get('deployment-callable') == 'true' and 'deployment-codebase' not in labels,'OWNERSHIP')
    checked = content(payload)
    desired = init.desired_service('createEmployeeLinkPendingV1',CONFIG)
    _, missing = init.validate_prior_service(before,desired)
    body = {'name':FUNCTION,
            'buildConfig':{'source':{'storageSource':copy.deepcopy(SOURCE)},
                           'serviceAccount':init.contract.WORKER,'dockerRepository':init.contract.REPOSITORY},
            'serviceConfig':desired,
            'labels':{**labels,init.contract.HASH_LABEL:checked['cliEndpointHash']}}
    return {'before':copy.deepcopy(before),'body':body,'mask':','.join(init.MASK),
            'initializedFields':missing,'content':checked,'source':copy.deepcopy(SOURCE),
            'buildAuthorized':False,'apiCompareAndSwap':False}


def verify(request, immediately_before, payload):
    require(type(request) is dict and init.same(request,make_request(immediately_before,payload)),'REQUEST_DRIFT')
    return {'status':'LOCAL_CORRECTED_REQUEST_PASS','beforeSha256':TARGET_SHA,
            'requestSha256':digest(request['body']),'buildAuthorized':False}
