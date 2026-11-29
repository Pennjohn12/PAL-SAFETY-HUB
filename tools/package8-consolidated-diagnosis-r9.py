"""Historical evidence classification and explicitly gated Staging metadata GETs.

No deployments, application calls, data access, IAM writes, or recovery actions.
Only fixed enums and approved Function names leave the process.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request

HOME = Path('/home/jvpanettiere')
PIN = ('pal-p8-disabled-readback-f5f3d24.py', 13766,
       '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9')
PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
ACCOUNT = 'jvpanettiere@gmail.com'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
STATES = {'ACTIVE', 'FAILED', 'DEPLOYING', 'DELETING', 'UNKNOWN'}
CATEGORIES = {
    'BUILD_PERMISSION': r'(?is)\b(?:build|build service account)\b.{0,160}\b(?:permission denied|missing permissions?|does not have permission)\b',
    'DEPENDENCY_ENGINE': r'(?i)\b(?:EBADENGINE|ERR_PNPM_UNSUPPORTED_ENGINE)\b',
    'DEPENDENCY_LOCK': r'(?i)\b(?:ERR_PNPM_OUTDATED_LOCKFILE|EUSAGE)\b',
    'BUILD_FAILURE': r'(?i)\bbuild failed with status:\s*FAILURE\b',
    'RUN_CREATE': r'(?i)\b(?:failed to create|could not create) (?:the )?Cloud Run service\b',
    'RUN_HEALTH': r'(?i)\b(?:container failed to start|health check failed|failed to start and listen)\b',
    'IAM_INVOKER': r'(?i)\b(?:failed to set IAM policy|unable to set the invoker)\b',
    'API_DISABLED': r'(?i)\b(?:SERVICE_DISABLED|API has not been used in project)\b',
    'QUOTA': r'(?i)\b(?:RESOURCE_EXHAUSTED|QUOTA_EXCEEDED)\b',
    'TIMEOUT': r'(?i)\b(?:DEADLINE_EXCEEDED|operation timed out)\b',
    'CLI_ORCHESTRATION': r'(?i)^Error: An unexpected error has occurred\.?$',
}
FAMILIES = {'BUILD_PERMISSION':'BUILD', 'BUILD_FAILURE':'BUILD', 'DEPENDENCY_ENGINE':'BUILD', 'DEPENDENCY_LOCK':'BUILD',
            'RUN_CREATE':'RUN', 'RUN_HEALTH':'RUN', 'IAM_INVOKER':'IAM', 'API_DISABLED':'PLATFORM',
            'QUOTA':'PLATFORM', 'TIMEOUT':'PLATFORM', 'CLI_ORCHESTRATION':'CLI'}
DISPOSITIONS = {'BUILD':'BUILD_STAGE_SYSTEMIC', 'RUN':'RUN_CREATE_SYSTEMIC', 'IAM':'INVOKER_STAGE_SYSTEMIC',
                'PLATFORM':'PLATFORM_STAGE_SYSTEMIC', 'CLI':'CLI_STAGE_SYSTEMIC'}


def aggregate(groups, log_group):
    families = [{FAMILIES[c] for c in group if c in FAMILIES} for group in groups]
    if not any(families):
        log_families = {FAMILIES[c] for c in log_group if c in FAMILIES}
        if len(log_families) == 1:
            return DISPOSITIONS[next(iter(log_families))], 'LOG_ONLY'
        return 'INSUFFICIENT_OFFLINE_EVIDENCE', 'NONE'
    union = set.union(*families)
    common = set.intersection(*families)
    if len(union) == len(common) == 1:
        return DISPOSITIONS[next(iter(common))], 'FUNCTION_MESSAGES'
    return 'MIXED', 'FUNCTION_MESSAGES'


def load_definitions():
    path = HOME / PIN[0]
    if path.resolve(strict=True) != path:
        raise ValueError('pin')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or stat.S_IMODE(before.st_mode) not in (0o600, 0o644) or before.st_size != PIN[1]):
            raise ValueError('pin')
        data = os.read(fd, PIN[1] + 1)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    attrs = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if (any(getattr(before, a) != getattr(after, a) for a in attrs)
            or len(data) != PIN[1] or hashlib.sha256(data).hexdigest() != PIN[2]):
        raise ValueError('pin')
    ns = {'__name__': 'p8_pinned_definitions'}
    exec(compile(data, 'p8_pinned', 'exec'), ns)
    return ns


def mapping(value):
    return value if isinstance(value, dict) else {}


def categories(text):
    if not isinstance(text, str):
        return {'UNCLASSIFIED'}
    return {key for key, pattern in CATEGORIES.items() if re.search(pattern, text)} or {'UNCLASSIFIED'}


def build_name(value):
    return value if isinstance(value, str) and re.fullmatch(
        r'projects/(?:pal-safety-hub-staging|353920863212)/locations/us-central1/builds/[A-Za-z0-9_-]{1,128}', value) else None


def profile(name, value, check):
    if not isinstance(value, dict):
        raise ValueError('saved schema')
    build = mapping(value.get('buildConfig'))
    service = mapping(value.get('serviceConfig'))
    messages = value.get('stateMessages', [])
    if not isinstance(messages, list) or len(messages) > 32 or any(not isinstance(m, dict) for m in messages):
        raise ValueError('message schema')
    found = set()
    severities = {'ERROR': 0, 'WARNING': 0, 'INFO': 0, 'UNKNOWN': 0}
    types = {'CloudBuild': 0, 'CloudRun': 0, 'UNKNOWN_TYPE': 0}
    for message in messages:
        found.update(categories(message.get('message')))
        severity = message.get('severity')
        severities[severity if isinstance(severity, str) and severity in severities else 'UNKNOWN'] += 1
        kind = message.get('type')
        types[kind if isinstance(kind, str) and kind in types else 'UNKNOWN_TYPE'] += 1
    state = value.get('state') if value.get('state') in STATES else 'UNKNOWN'
    exact = 'EXACT'
    try:
        check.verify_function(name, value)
    except Exception:
        exact = 'DRIFT'
    disabled = mapping(service.get('environmentVariables')).get('PAL_EMPLOYEE_LINK_ACTIVATION_MODE') == 'disabled'
    worker = build.get('serviceAccount') in {f'projects/{p}/serviceAccounts/{check.BUILD_WORKER}' for p in (PROJECT, NUMBER)}
    source = mapping(mapping(build.get('source')).get('storageSource'))
    source_valid = all(isinstance(source.get(k), str) and bool(source[k]) for k in ('bucket', 'object', 'generation'))
    binding = service.get('service')
    binding_valid = isinstance(binding, str) and binding in {f'projects/{p}/locations/us-central1/services/{name.lower()}' for p in (PROJECT, NUMBER)}
    timestamps = 0
    for key in ('createTime', 'updateTime'):
        try:
            check.stamp(value.get(key)); timestamps += 1
        except Exception:
            pass
    line = (f'P8_CAUSE_HISTORICAL|NAME={name}|STATE={state}|PROFILE={exact}|MESSAGES={len(messages)}'
            f'|BUILD_VALID={int(build_name(build.get("build")) is not None)}|WORKER_EXACT={int(worker)}'
            f'|RUNTIME_EXACT={int(build.get("runtime")=="nodejs22" and build.get("entryPoint")==name)}'
            f'|SOURCE_PRESENT={int(source_valid)}|SERVICE_BINDING={int(binding_valid)}|VALID_TIMESTAMPS={timestamps}'
            f'|MESSAGE_ERRORS={severities["ERROR"]}|MESSAGE_WARNINGS={severities["WARNING"]}|MESSAGE_INFO={severities["INFO"]}|MESSAGE_UNKNOWN={severities["UNKNOWN"]}'
            f'|TYPE_BUILD={types["CloudBuild"]}|TYPE_RUN={types["CloudRun"]}|TYPE_UNKNOWN={types["UNKNOWN_TYPE"]}'
            f'|DISABLED={int(disabled)}|CATEGORY={",".join(sorted(found)) or "NONE"}')
    return line, found, build_name(build.get('build'))


def offline(ns):
    files = ns['evidence_files']()
    expected = set(ns['BASE_FILES']) | {'firebase-debug.log'} | {
        name + suffix for name in ns['NAMES'] for suffix in ('-function.json', '-run.json', '-iam.json')}
    if set(files) != expected or len(files) != 29:
        raise ValueError('evidence names')
    ns['evidence_summary'](files)
    if json.loads(files['deploy-exit.json'][0])['exit'] != 2:
        raise ValueError('exit')
    check = ns['load_postcheck']()
    lines, groups, builds = [], [], {}
    for name in ns['NAMES']:
        function, run, iam = [json.loads(files[name + suffix][0]) for suffix in ('-function.json', '-run.json', '-iam.json')]
        if not isinstance(function, dict) or run is not None or iam is not None:
            raise ValueError('saved pattern')
        line, group, build = profile(name, function, check)
        lines.append(line); groups.append(group)
        builds[name] = {'name': build, 'source': mapping(mapping(function.get('buildConfig')).get('source')).get('storageSource'),
                        'function': function.get('name')}
    log_group = categories(files['deploy.log'][0].decode('utf-8', errors='replace'))
    disposition, evidence_source = aggregate(groups, log_group)
    lines.append(f'P8_CAUSE_HISTORICAL_TOTAL|FUNCTIONS=7|DEPLOY_EXIT=2|DISPOSITION={disposition}|EVIDENCE_SOURCE={evidence_source}|LOG_CATEGORY={",".join(sorted(log_group))}')
    return lines, builds, disposition


def context_command(args, cap, project_override=False):
    env = {'HOME': str(HOME), 'PATH': '/usr/bin:/bin', 'CLOUDSDK_CONFIG': str(HOME / '.config/gcloud'),
           'CLOUDSDK_PYTHON': '/usr/bin/python3.12', 'CLOUDSDK_CORE_DISABLE_PROMPTS': '1',
           'CLOUDSDK_CORE_DISABLE_FILE_LOGGING': 'true'}
    if project_override:
        env['CLOUDSDK_CORE_PROJECT'] = PROJECT
    with subprocess.Popen(['/usr/bin/timeout', '--signal=TERM', '--kill-after=5s', '30s', GCLOUD, *args],
                          env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        data = proc.stdout.read(cap + 1)
        if len(data) > cap:
            proc.terminate(); return 1, b''
        return proc.wait(timeout=35), data


def context():
    rc, data = context_command(['auth', 'list', '--filter=status:ACTIVE', '--format=value(account)'], 256)
    result = 'COMMAND_FAILED' if rc else 'EXACT' if data == (ACCOUNT + '\n').encode() else 'MISMATCH'
    print('P8_CONTEXT|ACCOUNT_' + result)
    if result != 'EXACT': raise ValueError('context')
    project_args = ['config', 'get-value', 'project']
    rc, data = context_command(project_args, 256)
    override = False
    if not rc and data == (PROJECT + '\n').encode():
        print('P8_CONTEXT|PROJECT_EXACT')
    elif not rc and data in (b'(unset)\n', b'\n', b''):
        override = True
        rc, data = context_command(project_args, 256, project_override=True)
        if rc or data != (PROJECT + '\n').encode():
            print('P8_CONTEXT|PROJECT_MISMATCH'); raise ValueError('context')
        print('P8_CONTEXT|PROJECT_UNSET_OVERRIDE_VERIFIED')
    else:
        print('P8_CONTEXT|PROJECT_' + ('COMMAND_FAILED' if rc else 'MISMATCH'))
        raise ValueError('context')
    rc, data = context_command(['auth', 'print-access-token', '--account=' + ACCOUNT], 4096,
                               project_override=override)
    valid = not rc and re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,4095}\n', data)
    print('P8_CONTEXT|TOKEN_' + ('COMMAND_FAILED' if rc else 'VALID' if valid else 'MALFORMED'))
    if not valid: raise ValueError('token')
    return data[:-1].decode('ascii')


def build_get(opener, identifier, token):
    if build_name(identifier) != identifier or not identifier:
        raise ValueError('build scope')
    url = 'https://cloudbuild.googleapis.com/v1/' + identifier
    try:
        request = urllib.request.Request(url, headers={'Authorization':'Bearer '+token, 'Accept-Encoding':'identity'}, method='GET')
        with opener.open(request, timeout=20) as response:
            if response.status != 200 or response.geturl() != url or response.headers.get('Content-Encoding','identity') != 'identity':
                return 'MALFORMED', None
            data = response.read(2097153)
            if len(data) > 2097152: return 'MALFORMED', None
    except urllib.error.HTTPError as error:
        return ('NOT_FOUND' if error.code == 404 else 'FORBIDDEN' if error.code == 403 else 'HTTP_OTHER'), None
    except TimeoutError:
        return 'TIMEOUT', None
    except Exception:
        return 'TRANSPORT_ERROR', None
    try:
        value=json.loads(data)
        if (not isinstance(value,dict) or value.get('name') != identifier
                or enum(value.get('status'), BUILD_STATES) == 'UNKNOWN'):
            raise ValueError('shape')
        return 'OK', value
    except Exception:
        return 'MALFORMED', None


BUILD_STATES = {'STATUS_UNKNOWN','PENDING','QUEUED','WORKING','SUCCESS','FAILURE','INTERNAL_ERROR','TIMEOUT','CANCELLED','EXPIRED'}
FAILURES = {'FAILURE_TYPE_UNSPECIFIED','PUSH_FAILED','PUSH_IMAGE_NOT_FOUND','PUSH_NOT_AUTHORIZED','LOGGING_FAILURE','USER_BUILD_STEP','FETCH_SOURCE_FAILED'}
TRANSPORTS = ('OK','NOT_FOUND','FORBIDDEN','HTTP_OTHER','TIMEOUT','TRANSPORT_ERROR','MALFORMED')
STEP_LOG_LIMIT = 4194304
STEP_LOG_CATEGORIES = (
    'DEPENDENCY_ENGINE', 'DEPENDENCY_LOCK', 'DEPENDENCY_RESOLUTION',
    'REGISTRY_NETWORK', 'PACKAGE_MANIFEST', 'RESOURCE_LIMIT',
    'FILESYSTEM_PERMISSION', 'USER_SCRIPT', 'UNKNOWN', 'MIXED', 'MALFORMED'
)
STEP_LOG_PATTERNS = {
    'DEPENDENCY_ENGINE': (
        r'\bEBADENGINE\b', r'\bERR_PNPM_UNSUPPORTED_ENGINE\b',
        r'not compatible with (?:your )?version of node', r'unsupported engine'),
    'DEPENDENCY_LOCK': (
        r'\bERR_PNPM_OUTDATED_LOCKFILE\b',
        r'package-lock\.json.{0,160}(?:not in sync|out of date)',
        r'\bnpm ci\b.{0,160}(?:lock file|package-lock)'),
    'DEPENDENCY_RESOLUTION': (
        r'\bERESOLVE\b', r'\bERR_PNPM_PEER_DEP_ISSUES\b',
        r'no matching version found'),
    'REGISTRY_NETWORK': (
        r'\b(?:EAI_AGAIN|ENOTFOUND|ECONNRESET|ETIMEDOUT|ERR_SOCKET_TIMEOUT)\b',
        r'network request to .{1,320} failed'),
    'PACKAGE_MANIFEST': (
        r'\bENOENT\b.{0,320}\bpackage\.json\b', r'could not read package\.json',
        r'cannot find module'),
    'RESOURCE_LIMIT': (
        r'\bENOMEM\b', r'heap out of memory', r'no space left on device'),
    'FILESYSTEM_PERMISSION': (r'\bEACCES\b', r'permission denied'),
}
STEP_LOG_GENERIC = (
    r'\bELIFECYCLE\b', r'lifecycle script .{1,240} failed',
    r'command failed with exit code [1-9][0-9]*')


def enum(value, allowed):
    return value if isinstance(value, str) and value in allowed else 'UNKNOWN'


def step2_lines(data):
    if not isinstance(data, bytes) or not data or len(data) > STEP_LOG_LIMIT or b'\x00' in data:
        raise ValueError('step log')
    text = data.decode('utf-8', errors='strict')
    if '\r' in text:
        raise ValueError('step log')
    selected = []
    for line in text.splitlines():
        if len(line) > 16384:
            raise ValueError('step log')
        if re.match(r'^Step #2(?:\s|:|-)', line) or re.match(r'^ERROR:\s+build step 2(?:\s|$)', line, re.I):
            selected.append(line)
    return selected


def classify_step2_log(data):
    try:
        lines = step2_lines(data)
    except Exception:
        return 'MALFORMED'
    if not lines:
        return 'MALFORMED'
    text = '\n'.join(lines)
    found = {category for category, patterns in STEP_LOG_PATTERNS.items()
             if any(re.search(pattern, text, re.I | re.S) for pattern in patterns)}
    if not found and any(re.search(pattern, text, re.I | re.S) for pattern in STEP_LOG_GENERIC):
        found.add('USER_SCRIPT')
    if not found:
        return 'UNKNOWN'
    return next(iter(found)) if len(found) == 1 else 'MIXED'


def step2_metadata(value, saved, check):
    if not isinstance(value, dict) or value.get('status') != 'FAILURE':
        return 'DRIFT'
    if mapping(value.get('failureInfo')).get('type') != 'USER_BUILD_STEP':
        return 'DRIFT'
    if not nsafe_worker(value.get('serviceAccount'), check):
        return 'DRIFT'
    source = mapping(mapping(value.get('source')).get('storageSource'))
    if any(source.get(key) != saved['source'][key] for key in ('bucket','object','generation')):
        return 'DRIFT'
    steps = value.get('steps')
    if not isinstance(steps, list) or not (3 <= len(steps) <= 256) or any(not isinstance(step, dict) for step in steps):
        return 'MALFORMED'
    statuses = [enum(step.get('status'), BUILD_STATES) for step in steps]
    if 'UNKNOWN' in statuses:
        return 'MALFORMED'
    failed = [(index, status) for index, status in enumerate(statuses)
              if status in {'FAILURE','INTERNAL_ERROR','TIMEOUT','CANCELLED','EXPIRED'}]
    return 'EXACT' if failed == [(2, 'FAILURE')] else 'DRIFT'


def resolved_storage_source(value):
    source = mapping(mapping(value).get('sourceProvenance'))
    resolved = mapping(source.get('resolvedStorageSource'))
    values = tuple(resolved.get(key) for key in ('bucket', 'object', 'generation'))
    return resolved if all(isinstance(item, str) and item for item in values) else None


def step2_fields(value, saved, check, function):
    unavailable = {
        'SCHEMA': 'UNAVAILABLE', 'STATUS': 'UNAVAILABLE',
        'FAILURE_TYPE': 'UNAVAILABLE', 'WORKER': 'UNAVAILABLE',
        'SOURCE': 'UNAVAILABLE', 'STEPS': 'UNAVAILABLE',
    }
    if not isinstance(value, dict):
        return unavailable
    result = dict(unavailable)
    result['SCHEMA'] = 'VALID' if value.get('name') == saved.get('name') else 'INVALID'
    status = value.get('status')
    result['STATUS'] = ('FAILURE' if status == 'FAILURE' else 'OTHER'
                        if isinstance(status, str) and status in BUILD_STATES else 'INVALID')
    failure = mapping(value.get('failureInfo')).get('type')
    result['FAILURE_TYPE'] = ('USER_BUILD_STEP' if failure == 'USER_BUILD_STEP' else 'OTHER'
                              if isinstance(failure, str) and failure in FAILURES else 'INVALID')
    result['WORKER'] = 'EXPECTED' if nsafe_worker(value.get('serviceAccount'), check) else 'OTHER'
    function_source = resolved_storage_source(mapping(function).get('buildConfig'))
    build_source = resolved_storage_source(value)
    if function_source is None or build_source is None:
        result['SOURCE'] = 'INVALID'
    else:
        result['SOURCE'] = ('PROVENANCE_MATCH' if all(
            function_source.get(key) == build_source.get(key)
            for key in ('bucket', 'object', 'generation')) else 'MISMATCH')
    steps = value.get('steps')
    if (not isinstance(steps, list) or not (3 <= len(steps) <= 256)
            or any(not isinstance(step, dict) for step in steps)):
        result['STEPS'] = 'INVALID'
    else:
        statuses = [enum(step.get('status'), BUILD_STATES) for step in steps]
        if 'UNKNOWN' in statuses:
            result['STEPS'] = 'INVALID'
        else:
            failed = [(index, item) for index, item in enumerate(statuses)
                      if item in {'FAILURE', 'INTERNAL_ERROR', 'TIMEOUT',
                                  'CANCELLED', 'EXPIRED'}]
            result['STEPS'] = ('ONLY_STEP_2_FAILURE'
                               if failed == [(2, 'FAILURE')] else 'OTHER')
    return result


def build_log(identifier):
    if build_name(identifier) != identifier:
        raise ValueError('build scope')
    build_id = identifier.rsplit('/', 1)[1]
    env = {'HOME': str(HOME), 'PATH': '/usr/bin:/bin', 'CLOUDSDK_CONFIG': str(HOME / '.config/gcloud'),
           'CLOUDSDK_PYTHON': '/usr/bin/python3.12', 'CLOUDSDK_CORE_DISABLE_PROMPTS': '1',
           'CLOUDSDK_CORE_DISABLE_FILE_LOGGING': 'true', 'CLOUDSDK_CORE_PROJECT': PROJECT}
    args = ['/usr/bin/timeout', '--signal=TERM', '--kill-after=5s', '60s', GCLOUD,
            'builds', 'log', build_id, '--region=us-central1', '--project=' + PROJECT]
    proc = None
    def group_absent():
        try:
            os.killpg(proc.pid, 0)
        except ProcessLookupError:
            return True
        except Exception:
            return False
        return False
    def wait_group_absent(seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if group_absent():
                return True
            time.sleep(0.05)
        return group_absent()
    def stop_exact_group():
        if proc is None or group_absent():
            return True
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return True
        except Exception:
            return False
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            return False
        if wait_group_absent(5):
            return True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            return True
        except Exception:
            return False
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            return False
        return wait_group_absent(5)
    try:
        proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        data = proc.stdout.read(STEP_LOG_LIMIT + 1)
        if len(data) > STEP_LOG_LIMIT:
            return ('CAPPED' if stop_exact_group() else 'TEARDOWN_FAILED'), b''
        rc = proc.wait(timeout=65)
        if not stop_exact_group():
            return 'TEARDOWN_FAILED', b''
    except subprocess.TimeoutExpired:
        return ('TIMEOUT' if stop_exact_group() else 'TEARDOWN_FAILED'), b''
    except Exception:
        return ('COMMAND_FAILED' if stop_exact_group() else 'TEARDOWN_FAILED'), b''
    finally:
        if proc is not None and proc.stdout is not None:
            proc.stdout.close()
    return ('OK', data) if rc == 0 else ('COMMAND_FAILED', b'')


def step_live(ns, builds):
    token = ''
    try:
        validate_builds(ns, builds)
        token = context()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), ns['NoRedirect']())
        check = ns['load_postcheck']()
        rows = []
        counts = {key: 0 for key in STEP_LOG_CATEGORIES}
        incomplete = False
        for name in ns['NAMES']:
            function_url = f'https://cloudfunctions.googleapis.com/v2/projects/{PROJECT}/locations/us-central1/functions/{name}'
            function_transport, function = ns['get_json'](opener, function_url, token)
            current_build = build_name(mapping(mapping(function).get('buildConfig')).get('build'))
            current_function = mapping(function).get('name')
            expected_function = f'projects/{PROJECT}/locations/us-central1/functions/{name}'
            binding = ('EXACT' if function_transport == 'OK'
                       and current_function == expected_function
                       and current_build == builds[name]['name'] else 'DRIFT')
            transport, value = ('NOT_RUN', None)
            fields = {
                'SCHEMA': 'UNAVAILABLE', 'STATUS': 'UNAVAILABLE',
                'FAILURE_TYPE': 'UNAVAILABLE', 'WORKER': 'UNAVAILABLE',
                'SOURCE': 'UNAVAILABLE', 'STEPS': 'UNAVAILABLE',
            }
            log_transport, data = ('NOT_RUN', b'')
            category = 'UNKNOWN'
            if binding == 'EXACT':
                transport, value = build_get(opener, builds[name]['name'], token)
                if transport == 'OK':
                    fields = step2_fields(value, builds[name], check, function)
            expected = {
                'SCHEMA': 'VALID', 'STATUS': 'FAILURE',
                'FAILURE_TYPE': 'USER_BUILD_STEP', 'WORKER': 'EXPECTED',
                'STEPS': 'ONLY_STEP_2_FAILURE',
            }
            safe = all(fields[key] == expected[key] for key in expected)
            if binding == 'EXACT' and transport == 'OK' and safe:
                log_transport, data = build_log(builds[name]['name'])
                category = classify_step2_log(data) if log_transport == 'OK' else 'UNKNOWN'
            if binding != 'EXACT' or transport != 'OK' or not safe or log_transport != 'OK':
                incomplete = True
            counts[category] += 1
            rows.append(f'P8_STEP2_BUILD|NAME={name}|FUNCTION_GET={function_transport}|BINDING={binding}'
                        f'|BUILD_GET={transport}|SCHEMA={fields["SCHEMA"]}|STATUS={fields["STATUS"]}'
                        f'|FAILURE_TYPE={fields["FAILURE_TYPE"]}|WORKER={fields["WORKER"]}'
                        f'|SOURCE={fields["SOURCE"]}|STEPS={fields["STEPS"]}'
                        f'|LOG_GET={log_transport}|CATEGORY={category}')
        observed = {category for category, count in counts.items() if count and category != 'MALFORMED'}
        if incomplete or counts['MALFORMED']:
            disposition = 'INCOMPLETE'
        elif len(observed) == 1:
            disposition = 'SYSTEMIC_' + next(iter(observed))
        else:
            disposition = 'MIXED'
        for row in rows:
            print(row)
        print('P8_STEP2_TOTAL|' + '|'.join(f'{key}={counts[key]}' for key in STEP_LOG_CATEGORIES)
              + '|DISPOSITION=' + disposition)
        print('P8_STEP2_DIAGNOSTIC_COMPLETE')
    finally:
        token = ''


def validate_builds(ns, builds):
    if set(builds) != set(ns['NAMES']): raise ValueError('saved bindings')
    identifiers = []
    for name in ns['NAMES']:
        saved = mapping(builds[name])
        if (not build_name(saved.get('name')) or saved.get('function') !=
                f'projects/{PROJECT}/locations/us-central1/functions/{name}'):
            raise ValueError('saved binding')
        source = mapping(saved.get('source'))
        if not all(isinstance(source.get(k), str) and source[k] for k in ('bucket','object','generation')):
            raise ValueError('saved source')
        identifiers.append(saved['name'])
    if len(set(identifiers)) != 7: raise ValueError('duplicate builds')


def build_profile(name, transport, value, saved, check):
    value = mapping(value)
    status = enum(value.get('status'), BUILD_STATES)
    failure = enum(mapping(value.get('failureInfo')).get('type'), FAILURES)
    worker = nsafe_worker(value.get('serviceAccount'), check)
    source = mapping(mapping(value.get('source')).get('storageSource'))
    source_match = all(source.get(k) == saved['source'][k] for k in ('bucket','object','generation'))
    timeline = 'INVALID_OR_MISSING'
    try:
        stamps = [check.stamp(value.get(k)) for k in ('createTime','startTime','finishTime')]
        timeline = 'VALID_ORDERED' if stamps == sorted(stamps) else 'INVALID_ORDER'
    except Exception: pass
    steps = value.get('steps')
    step_valid = isinstance(steps, list) and len(steps) <= 256 and all(isinstance(s,dict) for s in steps)
    unknown_steps = sum(enum(s.get('status'), BUILD_STATES)=='UNKNOWN' for s in steps) if step_valid else 0
    step_valid = step_valid and unknown_steps == 0
    failed = [(i, enum(s.get('status'), BUILD_STATES)) for i,s in enumerate(steps)] if step_valid else []
    failed = [(i,s) for i,s in failed if s in {'FAILURE','INTERNAL_ERROR','TIMEOUT','CANCELLED','EXPIRED'}]
    cats = categories(value.get('statusDetail')) | categories(mapping(value.get('failureInfo')).get('detail'))
    cats.discard('UNCLASSIFIED')
    if not cats: cats={'UNCLASSIFIED'}
    line = (f'P8_CURRENT_BUILD|NAME={name}|GET={transport}|STATUS={status}|FAILURE_TYPE={failure}'
            f'|WORKER_EXACT={int(worker)}|SOURCE_MATCH={int(source_match)}|TIMELINE={timeline}'
            f'|STEP_SCHEMA={"VALID" if step_valid else "INVALID_OR_MISSING"}|STEP_COUNT={len(steps) if step_valid else 0}'
            f'|UNKNOWN_STEP_STATUS_COUNT={unknown_steps}|FAILED_STEP_COUNT={len(failed) if step_valid else "UNVERIFIABLE"}|FAILED_STEPS={(",".join(str(i)+":"+s for i,s in failed) or "NONE") if step_valid else "UNVERIFIABLE"}'
            f'|CATEGORY={",".join(sorted(cats))}')
    return line, status, cats


def nsafe_worker(value, check):
    try:
        check.build_worker(value); return True
    except Exception: return False


def live(ns, builds):
    token = ''
    try:
        validate_builds(ns, builds)
        token = context()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), ns['NoRedirect']())
        check = ns['load_postcheck']()
        lines = []
        counts = {key:0 for key in ('CONFORMING','DRIFT','PARTIAL','ABSENT','UNVERIFIABLE')}
        transports = {key:0 for key in TRANSPORTS}
        statuses = {key:0 for key in sorted(BUILD_STATES | {'UNKNOWN'})}
        category_counts = {key:0 for key in sorted(set(CATEGORIES) | {'UNCLASSIFIED'})}
        bindings = []
        for name in ns['NAMES']:
            base = f'https://cloudfunctions.googleapis.com/v2/projects/{PROJECT}/locations/us-central1/functions/{name}'
            fs, function = ns['get_json'](opener, base, token)
            run_name = f'projects/{PROJECT}/locations/us-central1/services/{name.lower()}'
            url = 'https://run.googleapis.com/v2/' + run_name
            rs, run = ns['get_json'](opener, url, token)
            ps, policy = ns['get_json'](opener, url + ':getIamPolicy', token)
            line, classification = ns['reconcile'](name, fs, function, rs, run, ps, policy, check)
            if fs == rs == 'NOT_FOUND':
                corrected = 'ABSENT' if ps == 'NOT_FOUND' else 'DRIFT' if ps == 'OK' else 'UNVERIFIABLE'
                line = line.replace('|CLASS='+classification+'|', '|CLASS='+corrected+'|', 1)
                classification = corrected
            current = build_name(mapping(mapping(function).get('buildConfig')).get('build'))
            binding = 'MISSING' if not current else 'MATCH_SAVED' if current == builds[name]['name'] else 'CHANGED'
            bindings.append(binding)
            try:
                detail, _, _ = profile(name, function, check)
                detail = detail.split('|STATE=',1)[1]
                detail = re.sub(r'\|DISABLED=[01](?=\||$)', '', detail)
            except Exception:
                detail = 'UNKNOWN|PROFILE=UNVERIFIABLE|MESSAGE_SCHEMA=MALFORMED'
            disabled = mapping(mapping(mapping(function).get('serviceConfig')).get('environmentVariables')).get('PAL_EMPLOYEE_LINK_ACTIVATION_MODE') == 'disabled'
            lines.append(line.split('|UPDATE=',1)[0].replace('P8_READBACK_RESOURCE','P8_CURRENT_RESOURCE',1)
                         +'|BUILD_BINDING='+binding+'|DISABLED_METADATA='+('PROVEN_DISABLED' if disabled else 'NOT_PROVEN')+'|STATE='+detail)
            counts[classification] += 1
            for transport in (fs,rs,ps): transports[transport] += 1
        for name in ns['NAMES']:
            transport,value = build_get(opener,builds[name]['name'],token)
            row,status,cats = build_profile(name,transport,value,builds[name],check)
            lines.append(row); transports[transport]+=1; statuses[status]+=1
            for cat in cats: category_counts[cat]+=1
        lines.append('P8_CURRENT_TOTAL|'+'|'.join(f'{key}={counts[key]}' for key in counts))
        for label, values in [('TRANSPORT',transports),('BUILD_STATUS',statuses),('BUILD_CATEGORY',category_counts)]:
            lines.append('P8_CURRENT_'+label+'_TOTAL|'+'|'.join(f'{k}={v}' for k,v in values.items()))
        uncertain = any(transports[k] for k in TRANSPORTS if k not in ('OK','NOT_FOUND'))
        disposition = ('CURRENT_UNVERIFIABLE' if uncertain else 'CURRENT_RESOURCES_CONVERGED' if counts['CONFORMING']==7
                       else 'CURRENT_BUILD_FAILURE_CONFIRMED' if statuses['FAILURE']==7 and all(b=='MATCH_SAVED' for b in bindings)
                       else 'CURRENT_PARTIAL')
        lines.append('P8_CURRENT_DISPOSITION|'+disposition)
        for line in lines: print(line)
        print('P8_CURRENT_RECONCILIATION_COMPLETE')
    finally:
        token = ''


def main():
    args = sys.argv[1:]
    if args not in (['--offline-only'], ['--approved-current-seven-builds'],
                    ['--approved-current-seven-build-step-logs']):
        print('P8_CAUSE_STOP|ARGUMENT'); return 1
    stage = 'PIN'
    try:
        ns = load_definitions()
        stage = 'OFFLINE'
        lines, builds, disposition = offline(ns)
        for line in lines: print(line)
        if args == ['--approved-current-seven-builds']:
            stage = 'LIVE'; live(ns, builds)
        elif args == ['--approved-current-seven-build-step-logs']:
            stage = 'STEP2'; step_live(ns, builds)
        print('P8_CAUSE_DIAGNOSTIC_COMPLETE'); return 0
    except Exception:
        print('P8_CAUSE_STOP|' + stage); return 1


if __name__ == '__main__':
    sys.exit(main())
