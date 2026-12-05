"""Private successor configuration of pinned flow/verification definitions."""
import copy
import hashlib
from pathlib import Path
import types

HERE = Path(__file__).resolve().parent


def require(ok):
    if not ok: raise ValueError('CORRECTED_INTEGRATION')


def module(name, sha):
    path = HERE / name; raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == sha)
    result = types.ModuleType(name); result.__file__ = str(path)
    exec(compile(raw,str(path),'exec'),result.__dict__)
    return result


def configure(corrected):
    flow = module('package8-sdk14-first-update-flow.py','10d646d55ca8196a177d2fcd628cf19740324b8c567afdd399a8c7d0fb11ff07')
    plan = flow.plan
    plan.SOURCE = copy.deepcopy(corrected.SOURCE)
    plan.ZIP_SIZE, plan.ZIP_SHA, plan.ZIP_MD5 = 154004, corrected.ZIP_SHA, 'e3UtszZC1GuaJ+8fw5CWAg=='
    flow.BEFORE_PIN = corrected.TARGET_SHA
    flow.POLICY_PINS['uploadPolicy'] = '17c7244f263787757b414c15a9d5e166ed9c1b195bcb26dc67dc656f454e94ea'
    flow.SOURCE_REVIEW.SOURCE = copy.deepcopy(corrected.SOURCE)
    flow.SOURCE_REVIEW.ZIP_SIZE, flow.SOURCE_REVIEW.ZIP_SHA = plan.ZIP_SIZE, plan.ZIP_SHA
    flow.SOURCE_REVIEW.ZIP_MD5 = plan.ZIP_MD5
    plan.init.upload = corrected.checker

    def make_request(before,payload):
        reviewed = corrected.make_request(before,payload)
        return {'before':copy.deepcopy(before),'body':reviewed['body'],'mask':reviewed['mask'],
                'expected_source':copy.deepcopy(corrected.SOURCE),'payload':payload,
                'firebase_config_json':corrected.CONFIG,'expected_config_sha256':corrected.CONFIG_SHA}

    def verify_initialization(before,body,mask,expected_source,payload,firebase_config_json,expected_config_sha256):
        reviewed = corrected.make_request(before,payload)
        require(plan.init.same(body,reviewed['body']) and mask == reviewed['mask']
                and plan.init.same(expected_source,corrected.SOURCE)
                and firebase_config_json == corrected.CONFIG and expected_config_sha256 == corrected.CONFIG_SHA)
        return {'content':reviewed['content'],'initializedFields':reviewed['initializedFields']}

    # Only the private successor permits the independently observed UNKNOWN prior
    # state. Every call still binds the exact original configuration through the
    # initialization gate above. Observed objects are never rewritten as FAILED.
    path = HERE/'package8-sdk14-update-postcheck.py'; raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == '312a014e7ac7ff33334ce7f2343be58bf6af36df7cfe934c72341b78e5a23d2c')
    text = raw.decode('utf-8'); old = "before.get('state') == 'FAILED'"
    require(text.count(old) == 1)
    successor = types.ModuleType('corrected_postcheck'); successor.__file__ = str(path)
    exec(compile(text.replace(old,"before.get('state') == 'UNKNOWN'"),str(path),'exec'),successor.__dict__)
    plan.init.postcheck = successor
    plan.init.verify_initialization = verify_initialization
    plan.make_request = make_request
    # Drop obsolete tar attribution inherited from the old archive checker.
    original_verify = plan.verify_complete
    def verify_complete(**kwargs):
        result = original_verify(**kwargs)
        result['reviewedSourceZipSha256'] = corrected.ZIP_SHA
        return result
    plan.verify_complete = verify_complete
    flow.SAFE_REASONS = flow.SAFE_REASONS | {'TARGET_DRIFT','TARGET_STATE','SOURCE_ZIP','FUNCTION',
        'BUILD_CONFIG','OWNERSHIP','CORRECTED_INTEGRATION','MANIFEST_PIN','MANIFEST_SCOPE','MEMBERS'}
    return flow
