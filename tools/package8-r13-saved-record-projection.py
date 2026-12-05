"""Offline, fixed-output projection of the preserved Package 8 R13 record."""
import hashlib
import os
from pathlib import Path
import re
import stat
import sys

HOME = Path('/home/jvpanettiere')
PRODUCER = HOME / 'pal-p8-routed-build-log-diagnosis-bfd4dcf-r13.py'
LAUNCHER = HOME / 'package8-routed-build-log-launcher-bfd4dcf-r13.py'
EVIDENCE = HOME / '.pal-p8-routed-build-log-bfd4dcf-r13'
RECORD = EVIDENCE / 'diagnostic.record'
PRODUCER_PIN = (9046, 'f1d6a4b2e2ed15dbce0261b8c638fe2c213f57aac1838e6007c74f86e313f880')
LAUNCHER_PIN = (8549, 'a28a40d8d26d87b4e47f1f15f71bb791d3649a7123c8041287389768df73d370')
TARGET = 'createEmployeeLinkPendingV1'
ROUTES = {'DEFAULT_LEGACY', 'LEGACY', 'GCS_ONLY', 'CLOUD_LOGGING_ONLY', 'NONE'}
TRANSPORTS = {'OK', 'COMMAND_FAILED', 'TIMEOUT', 'CAPPED', 'TEARDOWN_FAILED', 'NOT_RUN'}
STATUSES = {'VALID', 'EMPTY_OUTPUT', 'OUTPUT_INVALID', 'OVERSIZED_LINE', 'LOGGING_NONE'}
ERROR_CODES = {
    'LOCKFILE_CONFIG_MISMATCH', 'BAD_PM_VERSION', 'INSTALL_SCRIPTS_DISABLED',
    'FUNCTIONS_FRAMEWORK_MISSING', 'DEPENDENCY_ENGINE',
    'DEPENDENCY_RESOLUTION', 'REGISTRY_NETWORK', 'RESOURCE_LIMIT',
    'FILESYSTEM_PERMISSION', 'PNPM_INSTALL_FAILED', 'PNPM_PRUNE_FAILED',
    'MULTIPLE_KNOWN_ERROR_TOKENS', 'NO_KNOWN_ERROR_TOKEN',
}
TRANSPORT_INTERPRETATION = {
    'OK': 'SUCCEEDED', 'COMMAND_FAILED': 'FAILED', 'TIMEOUT': 'FAILED',
    'CAPPED': 'FAILED', 'TEARDOWN_FAILED': 'FAILED', 'NOT_RUN': 'NOT_APPLICABLE',
}
COMPLETENESS = {
    'VALID': 'BOUNDED_VALID_OUTPUT', 'EMPTY_OUTPUT': 'NO_OUTPUT',
    'OUTPUT_INVALID': 'INVALID_OUTPUT', 'OVERSIZED_LINE': 'OVERSIZED_OUTPUT',
    'LOGGING_NONE': 'NO_LOG_STORAGE',
}
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')


class Stop(Exception):
    def __init__(self, stage):
        super().__init__(stage)
        self.stage = stage if stage in {'ARGUMENT', 'PROVENANCE', 'EVIDENCE', 'RECORD'} else 'RECORD'


def stable_pinned(path, pin):
    path = Path(path)
    try:
        if path.parent != HOME or path.resolve(strict=True) != path:
            raise Stop('PROVENANCE')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            data = os.read(fd, pin[0] + 1)
            after = os.fstat(fd)
        finally:
            os.close(fd)
    except Stop:
        raise
    except Exception:
        raise Stop('PROVENANCE')
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
            or stat.S_IMODE(before.st_mode) not in (0o600, 0o644)
            or any(getattr(before, key) != getattr(after, key) for key in FIELDS)
            or len(data) != pin[0] or hashlib.sha256(data).hexdigest() != pin[1]
            or b'\r' in data or not data.endswith(b'\n')):
        raise Stop('PROVENANCE')


def stable_record_bytes():
    try:
        evidence = EVIDENCE.stat(follow_symlinks=False)
        if (EVIDENCE.resolve(strict=True) != EVIDENCE or not stat.S_ISDIR(evidence.st_mode)
                or evidence.st_uid != os.getuid() or stat.S_IMODE(evidence.st_mode) != 0o700):
            raise Stop('EVIDENCE')
        if RECORD.parent != EVIDENCE or RECORD.resolve(strict=True) != RECORD:
            raise Stop('EVIDENCE')
        fd = os.open(RECORD, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            data = os.read(fd, 4097)
            after = os.fstat(fd)
        finally:
            os.close(fd)
    except Stop:
        raise
    except Exception:
        raise Stop('EVIDENCE')
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
            or stat.S_IMODE(before.st_mode) != 0o600
            or any(getattr(before, key) != getattr(after, key) for key in FIELDS)
            or not (1 <= len(data) <= 4096)):
        raise Stop('EVIDENCE')
    return data


def project_record(data):
    try:
        text = data.decode('ascii', errors='strict')
    except Exception:
        raise Stop('RECORD')
    if b'\r' in data or not data.endswith(b'\n'):
        raise Stop('RECORD')
    lines = text.splitlines()
    if len(lines) != 2 or lines[1] != 'P8_R13_COMPLETE':
        raise Stop('RECORD')
    match = re.fullmatch(
        r'P8_R13_RESULT\|NAME=([^|]+)\|ROUTE=([^|]+)\|LOG_GET=([^|]+)'
        r'\|STATUS=([^|]+)\|CODE=([^|]+)', lines[0])
    if not match:
        raise Stop('RECORD')
    name, route, transport, status, code = match.groups()
    if (name != TARGET or route not in ROUTES or transport not in TRANSPORTS
            or status not in STATUSES or code not in ERROR_CODES):
        raise Stop('RECORD')
    if route == 'NONE':
        valid = (transport == 'NOT_RUN' and status == 'LOGGING_NONE'
                 and code == 'NO_KNOWN_ERROR_TOKEN')
    elif transport == 'NOT_RUN':
        valid = False
    elif transport != 'OK':
        valid = status == 'EMPTY_OUTPUT' and code == 'NO_KNOWN_ERROR_TOKEN'
    elif status != 'VALID':
        valid = (status in {'EMPTY_OUTPUT', 'OUTPUT_INVALID', 'OVERSIZED_LINE'}
                 and code == 'NO_KNOWN_ERROR_TOKEN')
    else:
        valid = True
    if not valid:
        raise Stop('RECORD')
    return (f'P8_R13_SAVED_RECORD|ROUTE={route}|LOG_GET={transport}|STATUS={status}|CODE={code}'
            f'|TRANSPORT={TRANSPORT_INTERPRETATION[transport]}'
            f'|COMPLETENESS={COMPLETENESS[status]}')


def main():
    if sys.argv != [sys.argv[0], '--approved-offline-record-projection']:
        print('P8_R13_SAVED_RECORD_FAIL|STAGE=ARGUMENT')
        return 1
    try:
        stable_pinned(PRODUCER, PRODUCER_PIN)
        stable_pinned(LAUNCHER, LAUNCHER_PIN)
        result = project_record(stable_record_bytes())
        print('P8_R13_SAVED_RECORD_PROJECTION_PASS')
        print(result)
        return 0
    except Stop as exc:
        print('P8_R13_SAVED_RECORD_FAIL|STAGE=' + exc.stage)
        return 1
    except Exception:
        print('P8_R13_SAVED_RECORD_FAIL|STAGE=RECORD')
        return 1


if __name__ == '__main__':
    sys.exit(main())
