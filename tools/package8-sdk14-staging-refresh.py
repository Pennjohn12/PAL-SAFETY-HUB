"""Read-only refresh using the unchanged, pinned historical metadata validators.

No deployment or release approval is produced. No historical logs are opened.
"""
import hashlib
import os
from pathlib import Path
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-readiness-r03-be866c5')
PINS = {
    'package8-disabled-readback-diagnostic.py': (13766, '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9'),
    'package8-disabled-postcheck.py': (7453, '9f2dbfb141459b55978e8ec8a21971bea5ea3d64e08eb52ec7363828535fe666'),
}


def load_pinned(name):
    path = ROOT / name
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        size, digest = PINS[name]
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size != size:
            raise ValueError('file metadata')
        data = os.read(fd, size + 1)
        after = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        if any(getattr(before, key) != getattr(after, key) for key in fields) or len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError('file changed')
    finally:
        os.close(fd)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(data, str(path), 'exec'), module.__dict__)
    return module


def collect(diag, check, opener, token, mark=lambda stage: None):
    counts = {key: 0 for key in ('CONFORMING', 'DRIFT', 'PARTIAL', 'ABSENT', 'UNVERIFIABLE')}
    lines = []
    for name in diag.NAMES:
        base = f'projects/{diag.PROJECT}/locations/{diag.REGION}'
        mark('FUNCTION_GET')
        fs, function = diag.get_json(opener, f'https://cloudfunctions.googleapis.com/v2/{base}/functions/{name}', token)
        mark('FUNCTION_LINK')
        bound = diag.bound_service(function)
        allowed = {f'projects/{p}/locations/{diag.REGION}/services/{name.lower()}' for p in (diag.PROJECT, diag.NUMBER)}
        run_name = bound if bound in allowed else f'{base}/services/{name.lower()}'
        url = 'https://run.googleapis.com/v2/' + run_name
        mark('RUN_GET')
        rs, run = diag.get_json(opener, url, token)
        mark('IAM_GET')
        ims, policy = diag.get_json(opener, url + ':getIamPolicy', token) if rs == 'OK' else ('SKIPPED', None)
        mark('RECONCILE')
        line, classification = diag.reconcile(name, fs, function, rs, run, ims, policy, check)
        counts[classification] += 1
        lines.append(line)
    return lines, counts


def require_root():
    info = ROOT.lstat()
    if ROOT.resolve(strict=True) != ROOT or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('root')


def main():
    if sys.argv[1:] != ['--read-only-seven-staging']:
        print('P8_SDK14_REFRESH_STOP|ARGUMENT')
        return 1
    token = ''
    stage = 'ROOT'
    diag = None
    original_command = None
    def mark(value):
        nonlocal stage
        allowed = ('FUNCTION_GET', 'FUNCTION_LINK', 'RUN_GET', 'IAM_GET', 'RECONCILE')
        if value not in allowed:
            stage = 'INTERNAL'
            raise ValueError('stage')
        stage = value
    try:
        require_root()
        stage = 'LOAD_READBACK'
        diag = load_pinned('package8-disabled-readback-diagnostic.py')
        stage = 'LOAD_POSTCHECK'
        check = load_pinned('package8-disabled-postcheck.py')
        # Existing command helper uses this only as its working directory.
        diag.ROOT = ROOT
        original_command = diag.command
        # Observe the unchanged helper's three exact commands, without adding
        # a second credential read, retry, new command or raw error output.
        def observed_command(args, cap):
            nonlocal stage
            commands = (
                ([diag.GCLOUD, 'auth', 'list', '--filter=status:ACTIVE', '--format=value(account)'], 256, 'ACCOUNT'),
                ([diag.GCLOUD, 'config', 'get-value', 'project'], 256, 'PROJECT'),
                ([diag.GCLOUD, 'auth', 'print-access-token', '--account=' + diag.ACCOUNT], 4096, 'TOKEN'),
            )
            for expected, expected_cap, label in commands:
                if args == expected and cap == expected_cap:
                    stage = label
                    # Select only the approved project for this invocation.
                    # Do not depend on Cloud Shell's inherited project setting
                    # or mutate the user's persisted gcloud configuration.
                    return original_command([*args, '--project=pal-safety-hub-staging'], cap)
            stage = 'COMMAND_SCOPE'
            raise ValueError('command scope')
        diag.command = observed_command
        stage = 'AUTH_CONTEXT'
        token = diag.active_context_and_token()
        stage = 'OPENER'
        opener = diag.urllib.request.build_opener(diag.urllib.request.ProxyHandler({}), diag.NoRedirect())
        lines, counts = collect(diag, check, opener, token, mark)
        token = ''
        stage = 'OUTPUT'
        for line in lines:
            print(line)
        print('P8_SDK14_REFRESH_TOTAL|' + '|'.join(f'{k}={v}' for k, v in counts.items()))
        print('P8_SDK14_REFRESH_SCOPE=HISTORICAL_PROFILE_ONLY_NOT_SOURCE_OR_RELEASE_VERIFICATION')
        if counts['UNVERIFIABLE']:
            print('P8_SDK14_REFRESH_STOP|INCOMPLETE')
            return 1
        print('P8_SDK14_REFRESH_COMPLETE')
        return 0
    except Exception:
        print('P8_SDK14_REFRESH_FAILURE_STAGE=' + stage)
        print('P8_SDK14_REFRESH_STOP|READ_ONLY')
        return 1
    finally:
        token = ''
        if original_command is not None:
            diag.command = original_command


if __name__ == '__main__':
    sys.exit(main())
