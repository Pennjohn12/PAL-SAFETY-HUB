"""One-build, fixed-output Package 8 R13 diagnosis through the documented build-log route."""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import sys
import urllib.request

HOME = Path('/home/jvpanettiere')
PROJECT = 'pal-safety-hub-staging'
TARGET = 'createEmployeeLinkPendingV1'
R9 = HOME / 'pal-p8-build-step-diagnostic-b615c95-r9.py'
R9_PIN = (32114, '432c954a5a0ce54c2f1d3d881ab16ff20de625b03cc1b8a838fc89b1973d730c')
LIMIT = 4 * 1024 * 1024
ROUTES = {'DEFAULT_LEGACY', 'LEGACY', 'GCS_ONLY', 'CLOUD_LOGGING_ONLY', 'NONE'}
ERROR_CODES = {
    'LOCKFILE_CONFIG_MISMATCH', 'BAD_PM_VERSION', 'INSTALL_SCRIPTS_DISABLED',
    'FUNCTIONS_FRAMEWORK_MISSING', 'DEPENDENCY_ENGINE',
    'DEPENDENCY_RESOLUTION', 'REGISTRY_NETWORK', 'RESOURCE_LIMIT',
    'FILESYSTEM_PERMISSION', 'PNPM_INSTALL_FAILED', 'PNPM_PRUNE_FAILED',
    'MULTIPLE_KNOWN_ERROR_TOKENS', 'NO_KNOWN_ERROR_TOKEN',
}

ERROR_PATTERNS = (
    ('LOCKFILE_CONFIG_MISMATCH', (
        r'\bERR_PNPM_OUTDATED_LOCKFILE\b',
        r'\bERR_PNPM_LOCKFILE_BREAKING_CHANGE\b',
        r'\bERR_PNPM_LOCKFILE_CONFIG_MISMATCH\b',
        r'Cannot install with ["\']?frozen-lockfile["\']?',
        r'pnpm-lock\.yaml[^\n]{0,256}(?:not up to date|outdated)',
    )),
    ('BAD_PM_VERSION', (
        r'\bERR_PNPM_BAD_PM_VERSION\b',
        r'pnpm was detected but [^\n]{1,80} is set in the packageManager package\.json field\.',
        r'finding pnpm version that matched',
        r'parsing packageManager package\.json field',
    )),
    ('INSTALL_SCRIPTS_DISABLED', (
        r'\bERR_PNPM_DISALLOW_BUILD_SCRIPTS\b',
        r'Ignored build scripts:',
        r'Run ["\']?pnpm approve-builds["\']?',
    )),
    ('FUNCTIONS_FRAMEWORK_MISSING', (
        r'This project is using pnpm but you have not included the Functions Framework in your dependencies\.',
    )),
    ('DEPENDENCY_ENGINE', (
        r'\bEBADENGINE\b', r'\bERR_PNPM_UNSUPPORTED_ENGINE\b',
    )),
    ('DEPENDENCY_RESOLUTION', (
        r'\bERESOLVE\b', r'\bERR_PNPM_PEER_DEP_ISSUES\b',
        r'\bERR_PNPM_NO_MATCHING_VERSION\b',
    )),
    ('REGISTRY_NETWORK', (
        r'\bEAI_AGAIN\b', r'\bENOTFOUND\b', r'\bECONNRESET\b',
        r'\bETIMEDOUT\b', r'\bERR_SOCKET_TIMEOUT\b',
    )),
    ('RESOURCE_LIMIT', (
        r'\bENOMEM\b', r'JavaScript heap out of memory', r'No space left on device',
    )),
    ('FILESYSTEM_PERMISSION', (
        r'\bEACCES\b', r'Permission denied',
    )),
    ('PNPM_INSTALL_FAILED', (r'installing pnpm dependencies:',)),
    ('PNPM_PRUNE_FAILED', (r'pruning devDependencies:',)),
)


def stable(path, pin):
    path = Path(path)
    if path.parent != HOME or path.resolve(strict=True) != path:
        raise ValueError('pin')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        data = os.read(fd, pin[0] + 1)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
            or stat.S_IMODE(before.st_mode) not in (0o600, 0o644)
            or any(getattr(before, key) != getattr(after, key) for key in fields)
            or len(data) != pin[0] or hashlib.sha256(data).hexdigest() != pin[1]
            or b'\r' in data or not data.endswith(b'\n')):
        raise ValueError('pin')
    return data


def load_r9():
    data = stable(R9, R9_PIN)
    ns = {'__name__': 'p8_r9_dependency'}
    exec(compile(data, 'p8_r9_dependency', 'exec'), ns)
    return ns


def silent_context(r9):
    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        token = r9['context']()
    lines = captured.getvalue().splitlines()
    allowed = (
        ['P8_CONTEXT|ACCOUNT_EXACT', 'P8_CONTEXT|PROJECT_EXACT', 'P8_CONTEXT|TOKEN_VALID'],
        ['P8_CONTEXT|ACCOUNT_EXACT', 'P8_CONTEXT|PROJECT_UNSET_OVERRIDE_VERIFIED',
         'P8_CONTEXT|TOKEN_VALID'],
    )
    if lines not in allowed or not isinstance(token, str) or not token:
        raise ValueError('context')
    return token


def routing_profile(build):
    if not isinstance(build, dict):
        raise ValueError('route')
    options = build.get('options', {})
    if not isinstance(options, dict):
        raise ValueError('route')
    logging = options.get('logging', 'LOGGING_UNSPECIFIED')
    allowed = {
        'LOGGING_UNSPECIFIED', 'LEGACY', 'GCS_ONLY', 'STACKDRIVER_ONLY',
        'CLOUD_LOGGING_ONLY', 'NONE',
    }
    if logging not in allowed:
        raise ValueError('route')
    bucket = build.get('logsBucket')
    if bucket is not None and (not isinstance(bucket, str) or not re.fullmatch(r'gs://[^\s]{1,1024}', bucket)):
        raise ValueError('route')
    default = options.get('defaultLogsBucketBehavior', 'DEFAULT_LOGS_BUCKET_BEHAVIOR_UNSPECIFIED')
    if default not in {'DEFAULT_LOGS_BUCKET_BEHAVIOR_UNSPECIFIED',
                       'REGIONAL_USER_OWNED_BUCKET', 'LEGACY_BUCKET'}:
        raise ValueError('route')
    if logging == 'NONE':
        return 'NONE'
    if logging in {'STACKDRIVER_ONLY', 'CLOUD_LOGGING_ONLY'}:
        return 'CLOUD_LOGGING_ONLY'
    if logging == 'GCS_ONLY':
        return 'GCS_ONLY'
    if logging == 'LEGACY':
        return 'LEGACY'
    return 'DEFAULT_LEGACY'


def build_log_lines(data):
    if not isinstance(data, bytes) or not data:
        return 'EMPTY_OUTPUT', []
    if len(data) > LIMIT or b'\x00' in data:
        return 'OUTPUT_INVALID', []
    try:
        text = data.decode('utf-8', errors='strict').replace('\r\n', '\n')
    except Exception:
        return 'OUTPUT_INVALID', []
    if '\r' in text:
        return 'OUTPUT_INVALID', []
    lines = text.splitlines()
    if not lines:
        return 'EMPTY_OUTPUT', []
    if any(len(line) > 16384 for line in lines):
        return 'OVERSIZED_LINE', []
    return 'VALID', lines


def classify_known_error(lines):
    if not lines:
        return 'NO_KNOWN_ERROR_TOKEN'
    if any(not isinstance(line, str) or len(line) > 16384 for line in lines):
        return 'NO_KNOWN_ERROR_TOKEN'
    text = '\n'.join(lines)
    matched = {
        code for code, patterns in ERROR_PATTERNS
        if any(re.search(pattern, text, flags=re.IGNORECASE) for pattern in patterns)
    }
    if not matched:
        return 'NO_KNOWN_ERROR_TOKEN'
    wrappers = {'PNPM_INSTALL_FAILED', 'PNPM_PRUNE_FAILED'}
    specific = matched - wrappers
    if len(specific) == 1:
        return next(iter(specific))
    if len(specific) > 1 or len(matched) != 1:
        return 'MULTIPLE_KNOWN_ERROR_TOKENS'
    return next(iter(matched))


def main():
    if sys.argv[1:] != ['--approved-one-routed-build-log']:
        print('P8_R13_STOP|STAGE=ARGUMENT')
        return 1
    stage = 'DEPENDENCY'
    token = ''
    try:
        r9 = load_r9()
        defs = r9['load_definitions']()
        _, builds, _ = r9['offline'](defs)
        r9['validate_builds'](defs, builds)
        saved = builds[TARGET]
        stage = 'CONTEXT'
        token = silent_context(r9)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), defs['NoRedirect']())
        stage = 'FUNCTION'
        url = f'https://cloudfunctions.googleapis.com/v2/projects/{PROJECT}/locations/us-central1/functions/{TARGET}'
        f_transport, function = defs['get_json'](opener, url, token)
        expected_function = f'projects/{PROJECT}/locations/us-central1/functions/{TARGET}'
        current_build = r9['build_name'](r9['mapping'](r9['mapping'](function).get('buildConfig')).get('build'))
        if f_transport != 'OK' or r9['mapping'](function).get('name') != expected_function or current_build != saved['name']:
            raise ValueError('function')
        stage = 'BUILD'
        b_transport, build = r9['build_get'](opener, saved['name'], token)
        fields = r9['step2_fields'](build, saved, defs['load_postcheck'](), function)
        required = {
            'SCHEMA': 'VALID', 'STATUS': 'FAILURE', 'FAILURE_TYPE': 'USER_BUILD_STEP',
            'WORKER': 'EXPECTED', 'STEPS': 'ONLY_STEP_2_FAILURE',
        }
        if b_transport != 'OK' or any(fields[key] != value for key, value in required.items()):
            raise ValueError('build')
        route = routing_profile(build)
        stage = 'LOG'
        if route == 'NONE':
            transport, status, code = 'NOT_RUN', 'LOGGING_NONE', 'NO_KNOWN_ERROR_TOKEN'
        else:
            transport, raw = r9['build_log'](saved['name'])
            status, lines = build_log_lines(raw) if transport == 'OK' else ('EMPTY_OUTPUT', [])
            code = classify_known_error(lines) if status == 'VALID' else 'NO_KNOWN_ERROR_TOKEN'
        print(f'P8_R13_RESULT|NAME={TARGET}|ROUTE={route}|LOG_GET={transport}|STATUS={status}|CODE={code}')
        print('P8_R13_COMPLETE')
        return 0
    except Exception:
        print('P8_R13_STOP|STAGE=' + stage)
        return 1
    finally:
        token = ''


if __name__ == '__main__':
    sys.exit(main())
