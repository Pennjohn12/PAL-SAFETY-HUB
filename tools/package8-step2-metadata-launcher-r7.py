"""One-shot pinned launcher for the Package 8 R7 metadata projection."""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import sys

HOME = Path('/home/jvpanettiere')
UPLOAD_DIAGNOSTIC = HOME / 'package8-step2-metadata-projection-7f1f592-r7.py'
DEST_DIAGNOSTIC = HOME / 'pal-p8-step2-metadata-projection-7f1f592-r7.py'
EVIDENCE_ROOT = HOME / '.pal-p8-step2-metadata-7f1f592-r7'
DIAGNOSTIC_PIN = (
    14331, '026937f7e4ae1711368fe16b02989d97967116998b73a8c1dbaa06c0132747b8')
NAMES = (
    'createEmployeeLinkPendingV1', 'approveEmployeeLinkV1', 'revokeEmployeeLinkV1',
    'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1',
    'getMyLinkedEmployeeCenterV2', 'submitLinkedEmployeeFieldFormV2',
)
ROW_KEYS = (
    'NAME', 'FUNCTION_GET', 'BUILD_GET', 'SCHEMA', 'STATUS', 'FAILURE_TYPE',
    'WORKER', 'SOURCE', 'STEPS', 'CLASS',
)
ALLOWED = {
    'FUNCTION_GET': {
        'OK', 'NOT_FOUND', 'FORBIDDEN', 'HTTP_OTHER', 'TIMEOUT',
        'TRANSPORT_ERROR', 'MALFORMED',
    },
    'BUILD_GET': {
        'OK', 'NOT_RUN', 'NOT_FOUND', 'FORBIDDEN', 'HTTP_OTHER', 'TIMEOUT',
        'TRANSPORT_ERROR', 'MALFORMED',
    },
    'SCHEMA': {'VALID', 'INVALID', 'UNAVAILABLE'},
    'STATUS': {'FAILURE', 'OTHER', 'INVALID', 'UNAVAILABLE'},
    'FAILURE_TYPE': {'USER_BUILD_STEP', 'OTHER', 'INVALID', 'UNAVAILABLE'},
    'WORKER': {'EXPECTED', 'OTHER', 'INVALID', 'UNAVAILABLE'},
    'SOURCE': {'MATCH_FUNCTION', 'MISMATCH', 'INVALID', 'UNAVAILABLE'},
    'STEPS': {'ONLY_STEP_2_FAILURE', 'OTHER', 'INVALID', 'UNAVAILABLE'},
    'CLASS': {'EXPECTED', 'DRIFT', 'INCOMPLETE'},
}
STOP_STAGES = {
    'ARGUMENT', 'ACCOUNT', 'PROJECT', 'TOKEN', 'FUNCTION_GET',
    'BUILD_GET', 'OUTPUT',
}


class Stop(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason if reason in {
            'PROVENANCE', 'DESTINATION', 'DIAGNOSTIC', 'OUTPUT',
        } else 'OUTPUT'


def stable_file(path, size, digest):
    path = Path(path)
    try:
        if path.parent != HOME or path.resolve(strict=True) != path:
            raise Stop('PROVENANCE')
        before = path.lstat()
        if (not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode)
                or before.st_uid != os.getuid()
                or stat.S_IMODE(before.st_mode) not in (0o600, 0o644)
                or before.st_size != size):
            raise Stop('PROVENANCE')
        data = path.read_bytes()
        after = path.lstat()
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size',
                  'st_mtime_ns', 'st_ctime_ns')
        if (any(getattr(before, field) != getattr(after, field) for field in fields)
                or len(data) != size or hashlib.sha256(data).hexdigest() != digest
                or b'\r' in data or not data.endswith(b'\n')):
            raise Stop('PROVENANCE')
        compile(data, str(path), 'exec')
        return data
    except Stop:
        raise
    except Exception:
        raise Stop('PROVENANCE')


def absent(path):
    try:
        Path(path).lstat()
    except FileNotFoundError:
        return
    except Exception:
        raise Stop('DESTINATION')
    raise Stop('DESTINATION')


def write_new(path, data, mode=0o600):
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0),
        mode)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError('write')
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def create_root():
    try:
        os.mkdir(EVIDENCE_ROOT, 0o700)
        item = EVIDENCE_ROOT.lstat()
        if (EVIDENCE_ROOT.resolve(strict=True) != EVIDENCE_ROOT
                or not stat.S_ISDIR(item.st_mode) or stat.S_ISLNK(item.st_mode)
                or item.st_uid != os.getuid() or stat.S_IMODE(item.st_mode) != 0o700):
            raise Stop('DESTINATION')
        write_new(EVIDENCE_ROOT / 'STARTED', b'STARTED\n')
    except Stop:
        raise
    except Exception:
        raise Stop('DESTINATION')


def record(name, data):
    try:
        path = EVIDENCE_ROOT / name
        write_new(path, data)
        item = path.lstat()
        if (path.parent != EVIDENCE_ROOT or path.resolve(strict=True) != path
                or not stat.S_ISREG(item.st_mode) or stat.S_ISLNK(item.st_mode)
                or item.st_uid != os.getuid() or stat.S_IMODE(item.st_mode) != 0o600
                or path.read_bytes() != data):
            raise Stop('OUTPUT')
    except Stop:
        raise
    except Exception:
        raise Stop('OUTPUT')


def fields(line, prefix, keys):
    parts = line.split('|')
    if len(parts) != len(keys) + 1 or parts[0] != prefix:
        return None
    result = {}
    for part, key in zip(parts[1:], keys):
        if '=' not in part:
            return None
        observed, value = part.split('=', 1)
        if observed != key or key in result:
            return None
        result[key] = value
    return result


def validate_output(text, exit_code):
    if not isinstance(text, str) or '\r' in text or '\x00' in text or len(text) > 8192:
        return False
    if re.fullmatch(r'P8_R7_STOP\|STAGE=([A-Z_]+)\n', text):
        stage = text[len('P8_R7_STOP|STAGE='):-1]
        return exit_code == 1 and stage in STOP_STAGES
    if exit_code != 0 or not text.endswith('\n'):
        return False
    lines = text[:-1].split('\n')
    if len(lines) != 10:
        return False
    context = fields(lines[0], 'P8_R7_CONTEXT', ('ACCOUNT', 'PROJECT', 'TOKEN'))
    if (context is None or context['ACCOUNT'] != 'EXACT'
            or context['PROJECT'] not in ('EXACT', 'UNSET_OVERRIDE_VERIFIED')
            or context['TOKEN'] != 'VALID'):
        return False
    rows = []
    for expected, line in zip(NAMES, lines[1:8]):
        row = fields(line, 'P8_R7_METADATA', ROW_KEYS)
        if row is None or row['NAME'] != expected:
            return False
        if any(row[key] not in allowed for key, allowed in ALLOWED.items()):
            return False
        rows.append(row)
    total = fields(
        lines[8], 'P8_R7_TOTAL',
        ('FUNCTIONS', 'EXPECTED', 'DRIFT', 'INCOMPLETE', 'DISPOSITION'))
    if total is None or total['FUNCTIONS'] != '7':
        return False
    counts = {key: sum(row['CLASS'] == key for row in rows)
              for key in ('EXPECTED', 'DRIFT', 'INCOMPLETE')}
    if any(total[key] != str(counts[key]) for key in counts):
        return False
    disposition = ('EXPECTED' if counts['EXPECTED'] == 7 else
                   'INCOMPLETE' if counts['INCOMPLETE'] else 'DRIFT')
    return total['DISPOSITION'] == disposition and lines[9] == 'P8_R7_METADATA_COMPLETE'


def main(argv=None):
    if (sys.argv[1:] if argv is None else argv):
        print('P8_R7_LAUNCHER_FAIL|REASON=PROVENANCE')
        return 1
    root_created = False
    reason = 'PROVENANCE'
    try:
        diagnostic = stable_file(UPLOAD_DIAGNOSTIC, *DIAGNOSTIC_PIN)
        absent(DEST_DIAGNOSTIC)
        absent(EVIDENCE_ROOT)
        write_new(DEST_DIAGNOSTIC, diagnostic)
        stable_file(DEST_DIAGNOSTIC, *DIAGNOSTIC_PIN)
        create_root()
        root_created = True
        namespace = {'__name__': 'p8_r7_metadata_projection'}
        exec(compile(diagnostic, str(DEST_DIAGNOSTIC), 'exec'), namespace)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = namespace['main']([])
        text = output.getvalue()
        if not validate_output(text, exit_code):
            raise Stop('OUTPUT')
        data = text.encode('ascii')
        record('diagnostic.fixed', data)
        record('diagnostic.exit', (str(exit_code) + '\n').encode('ascii'))
        record('RESULT', b'PASS\n' if exit_code == 0 else b'STOP\n')
        print(text, end='')
        print('P8_R7_LAUNCHER_EXIT=' + str(exit_code))
        return exit_code
    except Stop as error:
        reason = error.reason
    except Exception:
        reason = 'DIAGNOSTIC'
    if root_created:
        try:
            record('REASON', (reason + '\n').encode('ascii'))
            record('RESULT', b'FAIL\n')
        except Exception:
            reason = 'OUTPUT'
    print('P8_R7_LAUNCHER_FAIL|REASON=' + reason)
    return 1


if __name__ == '__main__':
    sys.exit(main())
