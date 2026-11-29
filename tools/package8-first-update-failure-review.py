"""One approved read-only diagnosis; no update, polling, permissions or logs."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-first-update-46bea39')
OUT = ROOT / 'readonly-diagnosis-c3086d8.json'
PROJECT = 'pal-safety-hub-staging'
ACCOUNT = 'jvpanettiere@gmail.com'
FUNCTION = 'projects/' + PROJECT + '/locations/us-central1/functions/createEmployeeLinkPendingV1'
OPERATION = 'projects/' + PROJECT + '/locations/us-central1/operations/operation-1792444002183-65e37e407aad9-e202db03-4f3927f9'
PINS = {
    'package8-disabled-readback-diagnostic.py': (13766, '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9'),
    'package8-sdk14-source-upload.py': (10432, '15060e0a199b2cb077aef73e61d883733f0aaa76a7d3d46a225f8a624e7433ce'),
    'package8-sdk14-build-context.py': (12899, '2570397bf4dfd37d7becb2e7a5401e26fae6c28df5a764dbe5aca9d3ad648216'),
}


def require(ok):
    if not ok:
        raise ValueError('DIAG_INVALID')


def hints(text):
    require(type(text) is str and len(text) <= 65536)
    lower = text.lower()
    patterns = {
        'PERMISSION': r'permission|access denied|not authorized|forbidden',
        'SOURCE': r'source|fetch|download',
        'STORAGE': r'storage|bucket',
        'REGISTRY': r'artifact|registry|docker',
        'LOGGING': r'log bucket|logging|logwriter',
        'DEPENDENCY': r'npm|pnpm|dependency|dependencies|lockfile',
        'RUNTIME': r'entry point|entrypoint|health check|container|listen|startup',
        'SERVICE_ACCOUNT': r'service account|serviceaccount',
        'QUOTA': r'quota|resource exhausted',
        'CONFIGURATION': r'invalid argument|invalid_argument|configuration',
        'BUILD_FAILURE': r'build failed|build failure|non-zero|nonzero|exit status',
    }
    return {
        'categories': sorted(k for k, pattern in patterns.items() if re.search(pattern, lower)),
        'permissionsMentioned': sorted(set(re.findall(
            r'\b(?:storage|artifactregistry|logging|cloudbuild|iam|run|cloudfunctions)\.[a-zA-Z]+\.[a-zA-Z]+\b', text)))[:24],
        'restrictedBuilderMentioned': 'pal-staging-p8-build@' in text,
        'exactUploadMentioned': '3717da35-489c-48d3-b54c-3732a3a91608.zip' in text,
        'managedSourceMentioned': 'createEmployeeLinkPendingV1/function-source.zip' in text,
        'messagePresent': bool(text),
    }


def build_name(value):
    require(type(value) is str and re.fullmatch(
        r'projects/(?:pal-safety-hub-staging|353920863212)/locations/us-central1/builds/[A-Za-z0-9_-]{1,128}', value))
    return value.replace('projects/353920863212/', 'projects/' + PROJECT + '/', 1)


def selected(value, allowed):
    return value if type(value) is str and value in allowed else 'UNRECOGNIZED'


def main():
    record = {'status': 'STOP', 'stage': 'LOCAL', 'cli': 0, 'httpGets': 0, 'retryAllowed': False}
    token = None
    fd = None
    try:
        require(sys.argv[1:] == ['--read-once'])
        for directory in (ROOT, ROOT / 'tools'):
            s = directory.lstat()
            require(directory.resolve(strict=True) == directory and stat.S_ISDIR(s.st_mode)
                    and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700)
        modules = {}
        for name, (size, sha) in PINS.items():
            path = ROOT / 'tools' / name
            require(path.resolve(strict=True) == path)
            source_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                s = os.fstat(source_fd)
                require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
                        and stat.S_IMODE(s.st_mode) == 0o600 and s.st_size == size)
                raw = os.read(source_fd, size + 1)
                after = os.fstat(source_fd)
                require(all(getattr(s, k) == getattr(after, k) for k in
                            ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_uid', 'st_mtime_ns', 'st_ctime_ns')))
                require(len(raw) == size and hashlib.sha256(raw).hexdigest() == sha)
            finally:
                os.close(source_fd)
            module = types.ModuleType(name)
            module.__file__ = str(path)
            exec(compile(raw, str(path), 'exec'), module.__dict__)
            modules[name] = module
        transport = modules['package8-disabled-readback-diagnostic.py']
        upload = modules['package8-sdk14-source-upload.py']
        context = modules['package8-sdk14-build-context.py']
        transport.ROOT = ROOT
        # Exclusive retained evidence file also consumes this single diagnostic.
        fd = os.open(OUT, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)

        def command(args, cap=65536):
            require(record['cli'] < 3)
            record['cli'] += 1
            return transport.command([transport.GCLOUD, *args, '--project=' + PROJECT,
                                      '--account=' + ACCOUNT], cap)

        record['stage'] = 'SESSION'
        require(command(['auth', 'list', '--filter=status:ACTIVE', '--format=value(account)'], 256)
                == (ACCOUNT + '\n').encode())
        config = upload.parse(command(['config', 'list', '--format=json']))
        context.require_standard_context(config)
        require(config.get('core', {}).get('project') == PROJECT and config.get('core', {}).get('account') == ACCOUNT)
        for section in ('functions', 'builds', 'run', 'storage', 'iam'):
            require(config.get(section, {}) == {})
        raw = command(['auth', 'print-access-token'], 16384)
        require(re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,16382}\n', raw))
        token = raw[:-1].decode('ascii')

        def get(host, path):
            require(record['httpGets'] < 3)
            require((host == 'cloudfunctions.googleapis.com' and path in ('/v2/' + OPERATION, '/v2/' + FUNCTION))
                    or (host == 'cloudbuild.googleapis.com' and path == '/v1/' + record.get('build', '')))
            record['httpGets'] += 1
            _, raw = upload.http_once(host, path, None, {'Authorization': 'Bearer ' + token}, 'GET')
            return upload.parse(raw)

        record['stage'] = 'OPERATION'
        op = get('cloudfunctions.googleapis.com', '/v2/' + OPERATION)
        require(op.get('name') == OPERATION and op.get('done') is True)
        meta = op.get('metadata', {})
        require(meta.get('target') == FUNCTION and meta.get('verb') == 'update'
                and meta.get('@type') == 'type.googleapis.com/google.cloud.functions.v2.OperationMetadata')
        error = op.get('error', {})
        require(type(error.get('code')) is int and 1 <= error['code'] <= 16 and 'response' not in op)
        record['operation'] = OPERATION
        record['operationErrorCode'] = error['code']
        record['operationHints'] = hints(error.get('message', ''))
        stages = meta.get('stages', [])
        require(type(stages) is list and len(stages) <= 16)
        record['operationStages'] = [
            {'name': selected(s.get('name'), ('BUILD', 'SERVICE', 'TRIGGER', 'SERVICE_ROLLBACK', 'TRIGGER_ROLLBACK')),
             'state': selected(s.get('state'), ('NOT_STARTED', 'IN_PROGRESS', 'COMPLETE')),
             'hints': hints(s.get('message', ''))} for s in stages]
        if meta.get('buildName'):
            record['build'] = build_name(meta['buildName'])
            record['stage'] = 'BUILD'
            build = get('cloudbuild.googleapis.com', '/v1/' + record['build'])
            require(build_name(build.get('name')) == record['build'])
            record['buildStatus'] = selected(build.get('status'), ('STATUS_UNKNOWN', 'QUEUED', 'WORKING', 'SUCCESS', 'FAILURE', 'INTERNAL_ERROR', 'TIMEOUT', 'CANCELLED', 'EXPIRED', 'PENDING'))
            record['buildHints'] = hints(build.get('statusDetail', '') + '\n' + build.get('failureInfo', {}).get('detail', ''))
            record['buildFailureType'] = selected(build.get('failureInfo', {}).get('type'),
                ('FAILURE_TYPE_UNSPECIFIED', 'PUSH_FAILED', 'PUSH_IMAGE_NOT_FOUND', 'PUSH_NOT_AUTHORIZED', 'LOGGING_FAILURE', 'USER_BUILD_STEP', 'FETCH_SOURCE_FAILED'))
            steps = build.get('steps', [])
            require(type(steps) is list and len(steps) <= 64)
            record['steps'] = []
            for i, step in enumerate(steps):
                exit_code = step.get('exitCode')
                require(exit_code is None or type(exit_code) is int and -255 <= exit_code <= 255)
                record['steps'].append({'index': i, 'status': selected(step.get('status'),
                    ('QUEUED', 'WORKING', 'SUCCESS', 'FAILURE', 'INTERNAL_ERROR', 'TIMEOUT', 'CANCELLED', 'EXPIRED')), 'exitCode': exit_code})
        else:
            record['buildReferencePresent'] = False
        record['stage'] = 'FUNCTION'
        function = get('cloudfunctions.googleapis.com', '/v2/' + FUNCTION)
        require(function.get('name') == FUNCTION)
        record['functionState'] = selected(function.get('state'), ('ACTIVE', 'FAILED', 'DEPLOYING', 'DELETING', 'UNKNOWN'))
        record['disabled'] = function.get('serviceConfig', {}).get('environmentVariables', {}).get('PAL_EMPLOYEE_LINK_ACTIVATION_MODE') == 'disabled'
        record['status'] = 'READ_ONLY_DIAGNOSIS_COMPLETE'
    except Exception:
        record['status'] = 'STOP'
    finally:
        token = None
        if fd is not None:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(json.dumps(record, sort_keys=True).encode('ascii') + b'\n')
                stream.flush()
                os.fsync(stream.fileno())
        print('P8_FAILURE_REVIEW|' + json.dumps(record, sort_keys=True))
    return 0 if record['status'] == 'READ_ONLY_DIAGNOSIS_COMPLETE' else 1


if __name__ == '__main__':
    sys.exit(main())
