"""Fixed-output, read-only reconciliation for the Package 8 deployment stop."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime

HOME = Path('/home/jvpanettiere')
ROOT = HOME / '.pal-p8-disabled-execute-readinessfix'
PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
REGION = 'us-central1'
ACCOUNT = 'jvpanettiere@gmail.com'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
SOURCE_SHA = 'f856be49a0b2f7fbaf86c10e541a9eeaa9a837887efdd68fd137fe8bd47cc3f9'
NAMES = ('createEmployeeLinkPendingV1', 'approveEmployeeLinkV1', 'revokeEmployeeLinkV1',
         'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1',
         'getMyLinkedEmployeeCenterV2', 'submitLinkedEmployeeFieldFormV2')
POSTCHECK = ('pal-p8-disabled-postcheck-readinessfix.py', 7453,
             '9f2dbfb141459b55978e8ec8a21971bea5ea3d64e08eb52ec7363828535fe666')
BASE_FILES = {'STARTED': 1024, 'readiness.log': 65536, 'preflight.json': 4096,
              'deploy-start.json': 1024, 'deploy.log': 4194304,
              'deploy-exit.json': 1024, 'RESULT': 128}


def read_fd(path: Path, cap: int, modes=(0o600,)) -> tuple[bytes, os.stat_result]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or stat.S_IMODE(before.st_mode) not in modes or before.st_size > cap):
            raise ValueError('metadata')
        data = os.read(fd, cap + 1)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if len(data) != before.st_size or any(getattr(before, key) != getattr(after, key) for key in fields):
        raise ValueError('changed file')
    return data, before


def read_home_pin(name: str, size: int, digest: str) -> bytes:
    path = HOME / name
    if path.resolve(strict=True) != path:
        raise ValueError('pin path')
    data, _ = read_fd(path, size, (0o600, 0o644))
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError('pin bytes')
    return data


def evidence_files() -> dict[str, tuple[bytes, os.stat_result]]:
    root_stat = ROOT.lstat()
    if (ROOT.resolve(strict=True) != ROOT or not stat.S_ISDIR(root_stat.st_mode)
            or root_stat.st_uid != os.getuid() or stat.S_IMODE(root_stat.st_mode) != 0o700):
        raise ValueError('root')
    allowed = dict(BASE_FILES)
    # Firebase writes this private log in its deployment cwd. Preserve it and
    # bind its bytes in the existing manifest without displaying its contents.
    allowed['firebase-debug.log'] = 4194304
    for name in NAMES:
        allowed.update({name + '-function.json': 2097153,
                        name + '-run.json': 2097153,
                        name + '-iam.json': 2097153})
    actual = {entry.name for entry in os.scandir(ROOT)}
    if not set(BASE_FILES).issubset(actual) or not actual.issubset(allowed):
        raise ValueError('evidence names')
    return {name: read_fd(ROOT / name, allowed[name]) for name in sorted(actual)}


def load_postcheck():
    data = read_home_pin(*POSTCHECK)
    spec = importlib.util.spec_from_loader('p8_readback_postcheck', loader=None)
    module = importlib.util.module_from_spec(spec)
    exec(compile(data, POSTCHECK[0], 'exec'), module.__dict__)
    return module


def command(args: list[str], cap: int) -> bytes:
    env = {'HOME': str(HOME), 'PATH': '/usr/bin:/bin', 'CLOUDSDK_CORE_DISABLE_PROMPTS': '1'}
    with subprocess.Popen(['/usr/bin/timeout', '--signal=TERM', '--kill-after=5s', '30s', *args],
                          cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        data = child.stdout.read(cap + 1)
        if len(data) > cap:
            child.terminate()
            raise ValueError('command cap')
        if child.wait(timeout=35) != 0:
            raise ValueError('command')
    return data


def active_context_and_token() -> str:
    if command([GCLOUD, 'auth', 'list', '--filter=status:ACTIVE', '--format=value(account)'], 256) != (ACCOUNT + '\n').encode():
        raise ValueError('account')
    if command([GCLOUD, 'config', 'get-value', 'project'], 256) != (PROJECT + '\n').encode():
        raise ValueError('project')
    raw = command([GCLOUD, 'auth', 'print-access-token', '--account=' + ACCOUNT], 4096)
    if not re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,4095}\n', raw):
        raise ValueError('token')
    return raw[:-1].decode('ascii')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError('redirect')


def allowed_urls() -> set[str]:
    urls = set()
    for name in NAMES:
        urls.add(f'https://cloudfunctions.googleapis.com/v2/projects/{PROJECT}/locations/{REGION}/functions/{name}')
        for project in (PROJECT, NUMBER):
            base = f'https://run.googleapis.com/v2/projects/{project}/locations/{REGION}/services/{name.lower()}'
            urls.update((base, base + ':getIamPolicy'))
    return urls


def get_json(opener, url: str, access_token: str):
    if url not in allowed_urls():
        raise ValueError('API scope')
    request = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + access_token,
                                                   'Accept-Encoding': 'identity'}, method='GET')
    try:
        with opener.open(request, timeout=20) as response:
            if response.status != 200 or response.geturl() != url or response.headers.get('Content-Encoding', 'identity') != 'identity':
                return 'MALFORMED', None
            data = response.read(2097153)
    except urllib.error.HTTPError as error:
        return ('NOT_FOUND' if error.code == 404 else 'FORBIDDEN' if error.code == 403 else 'HTTP_OTHER'), None
    except (TimeoutError, socket.timeout):
        return 'TIMEOUT', None
    except Exception:
        return 'TRANSPORT_ERROR', None
    if len(data) > 2097152:
        return 'MALFORMED', None
    try:
        value = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return 'MALFORMED', None
    return ('OK', value) if isinstance(value, dict) else ('MALFORMED', None)


def evidence_summary(files) -> str:
    result = files['RESULT'][0].decode('ascii').strip()
    if result != 'P8_DISABLED_DEPLOY_STOP|READBACK':
        raise ValueError('result')
    started = json.loads(files['STARTED'][0])
    preflight = json.loads(files['preflight.json'][0])
    deploy_start = json.loads(files['deploy-start.json'][0])
    deploy_exit = json.loads(files['deploy-exit.json'][0])
    if (set(started) != {'at', 'project', 'sourceArchiveSha256'}
            or started['project'] != PROJECT or started['sourceArchiveSha256'] != SOURCE_SHA):
        raise ValueError('started')
    expected_preflight = {'project', 'region', 'sourceArchiveSha256', 'observedAt', 'p8Functions',
                          'p8RunServices', 'protectedBaselinesMatch', 'readinessPassed', 'billingDisposition'}
    if (set(preflight) != expected_preflight or preflight['project'] != PROJECT or preflight['region'] != REGION
            or preflight['sourceArchiveSha256'] != SOURCE_SHA or preflight['p8Functions'] != []
            or preflight['p8RunServices'] != [] or preflight['protectedBaselinesMatch'] is not True
            or preflight['readinessPassed'] is not True
            or preflight['billingDisposition'] != 'fresh-reviewed-project-costs'):
        raise ValueError('preflight')
    if set(deploy_start) != {'at'}:
        raise ValueError('deploy start')
    if (set(deploy_exit) != {'at', 'exit'} or type(deploy_exit['exit']) is not int
            or not 0 <= deploy_exit['exit'] <= 255):
        raise ValueError('deploy exit')
    def stamp(value):
        if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z', value):
            raise ValueError('timestamp')
        return datetime.fromisoformat(value[:-1] + '+00:00')
    times = [stamp(started['at']), stamp(preflight['observedAt']),
             stamp(deploy_start['at']), stamp(deploy_exit['at'])]
    if times != sorted(times):
        raise ValueError('timeline')
    log = files['deploy.log'][0]
    success = sum((f'functions[{name}(us-central1)] Successful create operation.').encode() in log for name in NAMES)
    file_manifest = '\n'.join(f'{name}:{meta.st_size}:{hashlib.sha256(data).hexdigest()}'
                              for name, (data, meta) in files.items()).encode()
    log_class = 'SEVEN_SUCCESS_PATTERNS' if success == 7 else 'PARTIAL_OR_UNCLASSIFIED'
    return (f'P8_READBACK_EVIDENCE|RESULT=STOP_READBACK|DEPLOY_EXIT={deploy_exit["exit"]}'
            f'|SOURCE_SHA256={SOURCE_SHA}|LOG_CLASS={log_class}|LOG_BYTES={len(log)}'
            f'|LOG_SHA256={hashlib.sha256(log).hexdigest()}|FILE_COUNT={len(files)}'
            f'|FILE_MANIFEST_SHA256={hashlib.sha256(file_manifest).hexdigest()}')


def iam_class(status: str, policy) -> str:
    if status != 'OK' or not isinstance(policy, dict):
        return 'UNVERIFIABLE'
    bindings = policy.get('bindings', [])
    if bindings == [{'role': 'roles/run.invoker', 'members': ['allUsers']}]:
        return 'EXACT_APPROVED'
    if not bindings:
        return 'ABSENT'
    return 'UNEXPECTED'


def safe_verify(call, *args) -> str:
    try:
        call(*args)
        return 'EXACT'
    except Exception:
        return 'DRIFT'


def bound_service(function):
    if not isinstance(function, dict):
        return None
    config = function.get('serviceConfig')
    return config.get('service') if isinstance(config, dict) else None


def reconcile(name, function_status, function, run_status, run, iam_status, policy, check) -> tuple[str, str]:
    statuses = (function_status, run_status, iam_status)
    function_profile = run_profile = 'UNVERIFIABLE'
    linkage = 'UNVERIFIABLE'
    update = 'UNVERIFIABLE'
    if function_status == 'NOT_FOUND':
        function_profile = 'ABSENT'
    elif function_status == 'OK':
        function_profile = safe_verify(check.verify_function, name, function)
        stamp = function.get('updateTime') if isinstance(function, dict) else None
        update = stamp if isinstance(stamp, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z', stamp) else 'INVALID'
    if run_status == 'NOT_FOUND':
        run_profile = 'ABSENT'
    elif run_status == 'OK':
        run_profile = safe_verify(check.verify_run, name, run, function)
    if function_status == run_status == 'OK':
        expected = bound_service(function)
        linkage = 'MATCH' if isinstance(run, dict) and run.get('name') == expected else 'MISMATCH'
    iam = iam_class(iam_status, policy)
    if function_status == run_status == 'NOT_FOUND':
        classification = 'ABSENT'
    elif any(value not in ('OK', 'NOT_FOUND', 'SKIPPED') for value in statuses):
        classification = 'UNVERIFIABLE'
    elif 'OK' in statuses and 'NOT_FOUND' in statuses:
        classification = 'PARTIAL'
    elif function_profile == run_profile == 'EXACT' and linkage == 'MATCH' and iam == 'EXACT_APPROVED':
        classification = 'CONFORMING'
    else:
        classification = 'DRIFT'
    line = (f'P8_READBACK_RESOURCE|NAME={name}|CLASS={classification}|FUNCTION_GET={function_status}'
            f'|RUN_GET={run_status}|IAM_GET={iam_status}|FUNCTION_PROFILE={function_profile}'
            f'|RUN_PROFILE={run_profile}|LINKAGE={linkage}|INVOKER={iam}|UPDATE={update}')
    return line, classification


def main() -> int:
    if sys.argv[1:] != ['--read-only-seven-staging']:
        print('P8_READBACK_DIAGNOSTIC_STOP|ARGUMENT')
        return 1
    access_token = ''
    try:
        files = evidence_files()
        print(evidence_summary(files))
        check = load_postcheck()
        access_token = active_context_and_token()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        counts = {key: 0 for key in ('CONFORMING', 'DRIFT', 'PARTIAL', 'ABSENT', 'UNVERIFIABLE')}
        for name in NAMES:
            function_url = f'https://cloudfunctions.googleapis.com/v2/projects/{PROJECT}/locations/{REGION}/functions/{name}'
            function_status, function = get_json(opener, function_url, access_token)
            bound = bound_service(function)
            allowed = {f'projects/{p}/locations/{REGION}/services/{name.lower()}' for p in (PROJECT, NUMBER)}
            run_name = bound if bound in allowed else f'projects/{PROJECT}/locations/{REGION}/services/{name.lower()}'
            run_url = 'https://run.googleapis.com/v2/' + run_name
            run_status, run = get_json(opener, run_url, access_token)
            if run_status == 'OK':
                iam_status, policy = get_json(opener, run_url + ':getIamPolicy', access_token)
            else:
                iam_status, policy = 'SKIPPED', None
            line, classification = reconcile(name, function_status, function, run_status, run, iam_status, policy, check)
            counts[classification] += 1
            print(line)
        access_token = ''
        print('P8_READBACK_TOTAL|' + '|'.join(f'{key}={counts[key]}' for key in counts))
        print('P8_READBACK_DIAGNOSTIC_PASS')
        return 0
    except Exception:
        print('P8_READBACK_DIAGNOSTIC_STOP|READ_ONLY')
        return 1
    finally:
        access_token = ''


if __name__ == '__main__':
    sys.exit(main())
