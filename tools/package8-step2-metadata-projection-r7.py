"""Fixed-output read-only projection for seven Package 8 build metadata records."""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

HOME = Path('/home/jvpanettiere')
PROJECT = 'pal-safety-hub-staging'
NUMBER = '353920863212'
ACCOUNT = 'jvpanettiere@gmail.com'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
BUILD_WORKER = '353920863212-compute@developer.gserviceaccount.com'
SIGKILL = getattr(signal, 'SIGKILL', 9)
NAMES = (
    'createEmployeeLinkPendingV1', 'approveEmployeeLinkV1', 'revokeEmployeeLinkV1',
    'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1',
    'getMyLinkedEmployeeCenterV2', 'submitLinkedEmployeeFieldFormV2',
)
BUILD_STATES = {
    'STATUS_UNKNOWN', 'PENDING', 'QUEUED', 'WORKING', 'SUCCESS', 'FAILURE',
    'INTERNAL_ERROR', 'TIMEOUT', 'CANCELLED', 'EXPIRED',
}
FAILURE_TYPES = {
    'FAILURE_TYPE_UNSPECIFIED', 'PUSH_FAILED', 'PUSH_IMAGE_NOT_FOUND',
    'PUSH_NOT_AUTHORIZED', 'LOGGING_FAILURE', 'USER_BUILD_STEP',
    'FETCH_SOURCE_FAILED',
}
TRANSPORTS = {
    'OK', 'NOT_FOUND', 'FORBIDDEN', 'HTTP_OTHER', 'TIMEOUT',
    'TRANSPORT_ERROR', 'MALFORMED',
}
ROW_KEYS = (
    'NAME', 'FUNCTION_GET', 'BUILD_GET', 'SCHEMA', 'STATUS', 'FAILURE_TYPE',
    'WORKER', 'SOURCE', 'STEPS', 'CLASS',
)
ROW_VALUES = {
    'FUNCTION_GET': TRANSPORTS,
    'BUILD_GET': TRANSPORTS | {'NOT_RUN'},
    'SCHEMA': {'VALID', 'INVALID', 'UNAVAILABLE'},
    'STATUS': {'FAILURE', 'OTHER', 'INVALID', 'UNAVAILABLE'},
    'FAILURE_TYPE': {'USER_BUILD_STEP', 'OTHER', 'INVALID', 'UNAVAILABLE'},
    'WORKER': {'EXPECTED', 'OTHER', 'INVALID', 'UNAVAILABLE'},
    'SOURCE': {'MATCH_FUNCTION', 'MISMATCH', 'INVALID', 'UNAVAILABLE'},
    'STEPS': {'ONLY_STEP_2_FAILURE', 'OTHER', 'INVALID', 'UNAVAILABLE'},
    'CLASS': {'EXPECTED', 'DRIFT', 'INCOMPLETE'},
}


class Stop(Exception):
    def __init__(self, stage):
        super().__init__(stage)
        self.stage = stage if stage in {
            'ARGUMENT', 'ACCOUNT', 'PROJECT', 'TOKEN', 'FUNCTION_GET',
            'BUILD_GET', 'OUTPUT',
        } else 'OUTPUT'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None


def mapping(value):
    return value if isinstance(value, dict) else {}


def build_name(value):
    pattern = (r'projects/(?:pal-safety-hub-staging|353920863212)/locations/'
               r'us-central1/builds/[A-Za-z0-9_-]{1,128}')
    return value if isinstance(value, str) and re.fullmatch(pattern, value) else None


def function_name(name):
    return f'projects/{PROJECT}/locations/us-central1/functions/{name}'


def source_shape(value):
    source = mapping(mapping(value).get('storageSource'))
    if set(source) < {'bucket', 'object', 'generation'}:
        return None
    values = tuple(source.get(key) for key in ('bucket', 'object', 'generation'))
    if not all(isinstance(item, str) and 1 <= len(item) <= 2048 for item in values):
        return None
    return values


def context_command(args, cap, project_override=False):
    env = {
        'HOME': str(HOME), 'PATH': '/usr/bin:/bin',
        'CLOUDSDK_CONFIG': str(HOME / '.config/gcloud'),
        'CLOUDSDK_PYTHON': '/usr/bin/python3.12',
        'CLOUDSDK_CORE_DISABLE_PROMPTS': '1',
        'CLOUDSDK_CORE_DISABLE_FILE_LOGGING': 'true',
    }
    if project_override:
        env['CLOUDSDK_CORE_PROJECT'] = PROJECT
    process = None

    def group_absent():
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            return True
        except Exception:
            return False
        return False

    def wait_absent(seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if group_absent():
                return True
            time.sleep(0.05)
        return group_absent()

    def stop_group():
        if process is None or group_absent():
            return True
        for stop_signal in (signal.SIGTERM, SIGKILL):
            try:
                os.killpg(process.pid, stop_signal)
            except ProcessLookupError:
                return True
            except Exception:
                return False
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            except Exception:
                return False
            if wait_absent(5):
                return True
        return False

    try:
        process = subprocess.Popen(
            ['/usr/bin/timeout', '--signal=TERM', '--kill-after=5s', '30s',
             GCLOUD, *args], env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            start_new_session=True)
        data = process.stdout.read(cap + 1)
        if len(data) > cap:
            stop_group()
            return 1, b''
        try:
            code = process.wait(timeout=35)
        except subprocess.TimeoutExpired:
            stop_group()
            return 1, b''
        if not stop_group():
            return 1, b''
        return code, data
    except Exception:
        if process is not None:
            stop_group()
        return 1, b''
    finally:
        if process is not None and process.stdout is not None:
            process.stdout.close()


def context():
    rc, data = context_command(
        ['auth', 'list', '--filter=status:ACTIVE', '--format=value(account)'], 256)
    if rc or data != (ACCOUNT + '\n').encode('ascii'):
        raise Stop('ACCOUNT')
    rc, data = context_command(['config', 'get-value', 'project'], 256)
    override = False
    if not rc and data == (PROJECT + '\n').encode('ascii'):
        project_state = 'EXACT'
    elif not rc and data in (b'(unset)\n', b'\n', b''):
        override = True
        rc, data = context_command(['config', 'get-value', 'project'], 256, True)
        if rc or data != (PROJECT + '\n').encode('ascii'):
            raise Stop('PROJECT')
        project_state = 'UNSET_OVERRIDE_VERIFIED'
    else:
        raise Stop('PROJECT')
    rc, data = context_command(
        ['auth', 'print-access-token', '--account=' + ACCOUNT], 4096, override)
    if rc or re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,4095}\n', data) is None:
        raise Stop('TOKEN')
    return data[:-1].decode('ascii'), project_state


def get_json(opener, url, token):
    try:
        request = urllib.request.Request(
            url, headers={'Authorization': 'Bearer ' + token,
                          'Accept-Encoding': 'identity'}, method='GET')
        with opener.open(request, timeout=20) as response:
            if (response.status != 200 or response.geturl() != url
                    or response.headers.get('Content-Encoding', 'identity') != 'identity'):
                return 'MALFORMED', None
            data = response.read(2097153)
            if len(data) > 2097152:
                return 'MALFORMED', None
    except urllib.error.HTTPError as error:
        return ('NOT_FOUND' if error.code == 404 else
                'FORBIDDEN' if error.code == 403 else 'HTTP_OTHER'), None
    except TimeoutError:
        return 'TIMEOUT', None
    except Exception:
        return 'TRANSPORT_ERROR', None
    try:
        value = json.loads(data)
        return ('OK', value) if isinstance(value, dict) else ('MALFORMED', None)
    except Exception:
        return 'MALFORMED', None


def fixed_status(value):
    status = mapping(value).get('status')
    if not isinstance(status, str) or status not in BUILD_STATES:
        return 'INVALID'
    return 'FAILURE' if status == 'FAILURE' else 'OTHER'


def fixed_failure_type(value):
    info = mapping(value).get('failureInfo')
    if not isinstance(info, dict):
        return 'INVALID'
    failure = info.get('type')
    if not isinstance(failure, str) or failure not in FAILURE_TYPES:
        return 'INVALID'
    return 'USER_BUILD_STEP' if failure == 'USER_BUILD_STEP' else 'OTHER'


def fixed_worker(value):
    worker = mapping(value).get('serviceAccount')
    allowed = {
        f'projects/{project}/serviceAccounts/{BUILD_WORKER}'
        for project in (PROJECT, NUMBER)
    }
    if not isinstance(worker, str):
        return 'INVALID'
    return 'EXPECTED' if worker in allowed else 'OTHER'


def fixed_source(value, function_source):
    observed = source_shape(mapping(value).get('source'))
    if observed is None or function_source is None:
        return 'INVALID'
    return 'MATCH_FUNCTION' if observed == function_source else 'MISMATCH'


def fixed_steps(value):
    steps = mapping(value).get('steps')
    if (not isinstance(steps, list) or not (3 <= len(steps) <= 256)
            or any(not isinstance(step, dict) for step in steps)):
        return 'INVALID'
    statuses = [step.get('status') for step in steps]
    if any(not isinstance(status, str) or status not in BUILD_STATES
           for status in statuses):
        return 'INVALID'
    failures = [(index, status) for index, status in enumerate(statuses)
                if status in {'FAILURE', 'INTERNAL_ERROR', 'TIMEOUT',
                              'CANCELLED', 'EXPIRED'}]
    return 'ONLY_STEP_2_FAILURE' if failures == [(2, 'FAILURE')] else 'OTHER'


def classify_build(build, identifier, function_source):
    if not isinstance(build, dict) or build.get('name') != identifier:
        return {
            'SCHEMA': 'INVALID', 'STATUS': 'UNAVAILABLE',
            'FAILURE_TYPE': 'UNAVAILABLE', 'WORKER': 'UNAVAILABLE',
            'SOURCE': 'UNAVAILABLE', 'STEPS': 'UNAVAILABLE',
            'CLASS': 'INCOMPLETE',
        }
    result = {
        'SCHEMA': 'VALID', 'STATUS': fixed_status(build),
        'FAILURE_TYPE': fixed_failure_type(build), 'WORKER': fixed_worker(build),
        'SOURCE': fixed_source(build, function_source), 'STEPS': fixed_steps(build),
    }
    expected = {
        'SCHEMA': 'VALID', 'STATUS': 'FAILURE',
        'FAILURE_TYPE': 'USER_BUILD_STEP', 'WORKER': 'EXPECTED',
        'SOURCE': 'MATCH_FUNCTION', 'STEPS': 'ONLY_STEP_2_FAILURE',
    }
    result['CLASS'] = ('INCOMPLETE' if 'INVALID' in result.values()
                       else 'EXPECTED' if result == expected else 'DRIFT')
    return result


def unavailable_row(name, function_get, build_get='NOT_RUN'):
    return {
        'NAME': name, 'FUNCTION_GET': function_get, 'BUILD_GET': build_get,
        'SCHEMA': 'UNAVAILABLE', 'STATUS': 'UNAVAILABLE',
        'FAILURE_TYPE': 'UNAVAILABLE', 'WORKER': 'UNAVAILABLE',
        'SOURCE': 'UNAVAILABLE', 'STEPS': 'UNAVAILABLE', 'CLASS': 'INCOMPLETE',
    }


def project_row(name, function_get, function, build_get='NOT_RUN', build=None):
    if function_get != 'OK':
        return unavailable_row(name, function_get)
    build_config = mapping(function).get('buildConfig')
    if (not isinstance(build_config, dict)
            or mapping(function).get('name') != function_name(name)):
        return unavailable_row(name, 'MALFORMED')
    identifier = build_name(build_config.get('build'))
    function_source = source_shape(build_config.get('source'))
    if identifier is None or function_source is None:
        return unavailable_row(name, 'MALFORMED')
    if build_get != 'OK':
        return unavailable_row(name, 'OK', build_get)
    row = {'NAME': name, 'FUNCTION_GET': 'OK', 'BUILD_GET': 'OK'}
    row.update(classify_build(build, identifier, function_source))
    return row


def format_row(row):
    if tuple(row) != ROW_KEYS or row['NAME'] not in NAMES:
        raise Stop('OUTPUT')
    for key, allowed in ROW_VALUES.items():
        if row[key] not in allowed:
            raise Stop('OUTPUT')
    return 'P8_R7_METADATA|' + '|'.join(f'{key}={row[key]}' for key in ROW_KEYS)


def collect(opener, token):
    rows = []
    for name in NAMES:
        function_url = ('https://cloudfunctions.googleapis.com/v2/'
                        + function_name(name))
        function_get, function = get_json(opener, function_url, token)
        if function_get != 'OK':
            rows.append(unavailable_row(name, function_get))
            continue
        build_config = mapping(function).get('buildConfig')
        identifier = build_name(mapping(build_config).get('build'))
        if (mapping(function).get('name') != function_name(name)
                or identifier is None or source_shape(mapping(build_config).get('source')) is None):
            rows.append(unavailable_row(name, 'MALFORMED'))
            continue
        build_get, build = get_json(
            opener, 'https://cloudbuild.googleapis.com/v1/' + identifier, token)
        rows.append(project_row(name, function_get, function, build_get, build))
    return rows


def render(rows, project_state):
    if (not isinstance(rows, list) or len(rows) != len(NAMES)
            or [row.get('NAME') for row in rows if isinstance(row, dict)] != list(NAMES)):
        raise Stop('OUTPUT')
    lines = [f'P8_R7_CONTEXT|ACCOUNT=EXACT|PROJECT={project_state}|TOKEN=VALID']
    lines.extend(format_row(row) for row in rows)
    counts = {key: sum(row['CLASS'] == key for row in rows)
              for key in ('EXPECTED', 'DRIFT', 'INCOMPLETE')}
    disposition = ('EXPECTED' if counts['EXPECTED'] == 7 else
                   'INCOMPLETE' if counts['INCOMPLETE'] else 'DRIFT')
    lines.append('P8_R7_TOTAL|FUNCTIONS=7|EXPECTED={EXPECTED}|DRIFT={DRIFT}'
                 '|INCOMPLETE={INCOMPLETE}|DISPOSITION={DISPOSITION}'.format(
                     **counts, DISPOSITION=disposition))
    lines.append('P8_R7_METADATA_COMPLETE')
    return '\n'.join(lines) + '\n'


def main(argv=None):
    if (sys.argv[1:] if argv is None else argv):
        print('P8_R7_STOP|STAGE=ARGUMENT')
        return 1
    token = ''
    stage = 'ACCOUNT'
    try:
        token, project_state = context()
        stage = 'FUNCTION_GET'
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        rows = collect(opener, token)
        stage = 'OUTPUT'
        print(render(rows, project_state), end='')
        return 0
    except Stop as error:
        stage = error.stage
    except Exception:
        pass
    finally:
        token = ''
    print('P8_R7_STOP|STAGE=' + stage)
    return 1


if __name__ == '__main__':
    sys.exit(main())
