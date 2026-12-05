"""One-shot, fixed-output Cloud Shell launcher for Package 8 R8 step-2 diagnosis."""
import hashlib
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time

HOME = Path('/home/jvpanettiere')
PYTHON = '/usr/bin/python3.12'
UPLOAD_DIAGNOSTIC = HOME / 'package8-consolidated-diagnosis-69ff008-r8.py'
UPLOAD_PARSER = HOME / 'package8-step2-output-parser-69ff008-r8.py'
DEST_DIAGNOSTIC = HOME / 'pal-p8-build-step-diagnostic-69ff008-r8.py'
DEST_PARSER = HOME / 'pal-p8-build-step-parser-69ff008-r8.py'
EVIDENCE = HOME / '.pal-p8-build-step-69ff008-r8'
DEPENDENCY = HOME / 'pal-p8-disabled-readback-f5f3d24.py'
DIAGNOSTIC_PIN = (31539, '18e5a5711202d58d2a4a194fd311945b67e627cc0df78e6a022c6f3463a320c4')
PARSER_PIN = (11065, '77006828939127988659136c206782fe3179f73e75950629ce93f639123d7406')
DEPENDENCY_PIN = (13766, '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9')
OUTPUT_LIMIT = 65536
ERROR_LIMIT = 4096
PARSER_LIMIT = 512
CAUSAL = {
    'DEPENDENCY_ENGINE', 'DEPENDENCY_LOCK', 'DEPENDENCY_RESOLUTION',
    'REGISTRY_NETWORK', 'PACKAGE_MANIFEST', 'RESOURCE_LIMIT',
    'FILESYSTEM_PERMISSION', 'USER_SCRIPT',
}
NAMES = {
    'createEmployeeLinkPendingV1', 'approveEmployeeLinkV1',
    'revokeEmployeeLinkV1', 'relinkEmployeeIdentityV1',
    'resumeMyEmployeeLinkOperationV1', 'getMyLinkedEmployeeCenterV2',
    'submitLinkedEmployeeFieldFormV2',
}
GAP_FIELDS = {
    'FUNCTION_GET', 'BINDING', 'BUILD_GET', 'SCHEMA', 'STATUS',
    'FAILURE_TYPE', 'WORKER', 'SOURCE', 'STEPS', 'LOG_GET', 'CATEGORY',
    'CAUSE_CONSISTENCY',
}
STAGES = {'PROVENANCE', 'DESTINATION', 'INSTALL', 'EVIDENCE', 'PROCESS',
          'OUTPUT', 'PARSER', 'TEARDOWN', 'COMPLETE'}


class Stop(Exception):
    def __init__(self, stage):
        super().__init__(stage)
        self.stage = stage if stage in STAGES else 'COMPLETE'


def stable_file(path, size, digest):
    path = Path(path)
    if path.parent != HOME or path.resolve(strict=True) != path:
        raise Stop('PROVENANCE')
    flags = (os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
             | getattr(os, 'O_BINARY', 0))
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or stat.S_IMODE(before.st_mode) not in (0o600, 0o644)
                or before.st_size != size):
            raise Stop('PROVENANCE')
        data = os.read(fd, size + 1)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if (any(getattr(before, key) != getattr(after, key) for key in fields)
            or len(data) != size or hashlib.sha256(data).hexdigest() != digest
            or b'\r' in data or not data.endswith(b'\n')):
        raise Stop('PROVENANCE')
    try:
        compile(data, str(path), 'exec')
    except Exception:
        raise Stop('PROVENANCE')
    return data


def absent(path):
    try:
        Path(path).lstat()
    except FileNotFoundError:
        return
    except Exception:
        raise Stop('DESTINATION')
    raise Stop('DESTINATION')


def write_new(path, data, mode=0o600):
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
             | getattr(os, 'O_BINARY', 0))
    fd = os.open(path, flags, mode)
    try:
        view = memoryview(data)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise OSError('write')
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)


def install_exact(path, data, pin):
    try:
        write_new(path, data)
    except Exception:
        raise Stop('INSTALL')
    stable_file(path, pin[0], pin[1])


def group_absent(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return True
    except Exception:
        return False
    return False


def wait_group_absent(pid, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if group_absent(pid):
            return True
        time.sleep(0.05)
    return group_absent(pid)


def settle_group(proc):
    if group_absent(proc.pid):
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
    if wait_group_absent(proc.pid, 5):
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
    return wait_group_absent(proc.pid, 5)


def run_bounded(args, timeout, output_limit, error_limit, cwd):
    env = {'HOME': str(HOME), 'PATH': '/usr/bin:/bin',
           'CLOUDSDK_CONFIG': str(HOME / '.config/gcloud'),
           'CLOUDSDK_PYTHON': PYTHON, 'CLOUDSDK_CORE_DISABLE_PROMPTS': '1',
           'CLOUDSDK_CORE_DISABLE_FILE_LOGGING': 'true'}
    proc = None
    streams = {}
    buffers = {'stdout': bytearray(), 'stderr': bytearray()}
    overflow = False
    timed_out = False
    try:
        proc = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
        selector = selectors.DefaultSelector()
        for name, stream in (('stdout', proc.stdout), ('stderr', proc.stderr)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, name)
            streams[name] = stream
        deadline = time.monotonic() + timeout
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            for key, _ in selector.select(min(0.2, remaining)):
                chunk = os.read(key.fileobj.fileno(), 8192)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                name = key.data
                limit = output_limit if name == 'stdout' else error_limit
                buffers[name].extend(chunk[:max(0, limit + 1 - len(buffers[name]))])
                if len(buffers[name]) > limit:
                    overflow = True
                    break
            if overflow:
                break
        if timed_out or overflow:
            if not settle_group(proc):
                return None, bytes(buffers['stdout'][:output_limit]), bytes(buffers['stderr'][:error_limit]), 'TEARDOWN'
            return None, bytes(buffers['stdout'][:output_limit]), bytes(buffers['stderr'][:error_limit]), 'TIMEOUT' if timed_out else 'OVERFLOW'
        rc = proc.wait(timeout=5)
        if not settle_group(proc):
            return None, bytes(buffers['stdout']), bytes(buffers['stderr']), 'TEARDOWN'
        return rc, bytes(buffers['stdout']), bytes(buffers['stderr']), 'COMPLETE'
    except Exception:
        if proc is not None and not settle_group(proc):
            return None, bytes(buffers['stdout']), bytes(buffers['stderr']), 'TEARDOWN'
        return None, bytes(buffers['stdout']), bytes(buffers['stderr']), 'PROCESS'
    finally:
        for stream in streams.values():
            try:
                stream.close()
            except Exception:
                pass


def exact_evidence_root():
    absent(EVIDENCE)
    try:
        os.mkdir(EVIDENCE, 0o700)
        item = EVIDENCE.lstat()
        if (not stat.S_ISDIR(item.st_mode) or stat.S_ISLNK(item.st_mode)
                or item.st_uid != os.getuid() or stat.S_IMODE(item.st_mode) != 0o700
                or EVIDENCE.resolve(strict=True) != EVIDENCE):
            raise Stop('EVIDENCE')
        write_new(EVIDENCE / 'STARTED', b'STARTED\n')
    except Stop:
        raise
    except Exception:
        raise Stop('EVIDENCE')


def record(name, data):
    path = EVIDENCE / name
    try:
        write_new(path, data)
        item = path.lstat()
        if (not stat.S_ISREG(item.st_mode) or stat.S_ISLNK(item.st_mode)
                or item.st_uid != os.getuid() or stat.S_IMODE(item.st_mode) != 0o600
                or item.st_size != len(data) or path.resolve(strict=True) != path
                or path.parent != EVIDENCE or path.read_bytes() != data):
            raise OSError('record')
    except Exception:
        raise Stop('EVIDENCE')


def parse_outcome(data):
    try:
        text = data.decode('ascii')
    except Exception:
        return None
    match = re.fullmatch(r'P8_BUILD_STEP_PARSE_CAUSE\|CATEGORY=([A-Z_]+)\n', text)
    if match and match.group(1) in CAUSAL:
        return ('CAUSE', match.group(1))
    match = re.fullmatch(
        r'P8_BUILD_STEP_PARSE_PREREQ\|NAME=([A-Za-z0-9]+)\|FIELD=([A-Z_]+)\n', text)
    if (match and match.group(1) in NAMES | {'AGGREGATE'}
            and match.group(2) in GAP_FIELDS):
        if ((match.group(1) == 'AGGREGATE')
                != (match.group(2) == 'CAUSE_CONSISTENCY')):
            return None
        return ('PREREQ', match.group(1), match.group(2))
    return None


def main(argv=None):
    if (sys.argv[1:] if argv is None else argv):
        print('P8_BUILD_STEP_R8_FAIL|STAGE=PROVENANCE')
        return 1
    evidence_created = False
    stage = 'PROVENANCE'
    try:
        stable_file(DEPENDENCY, *DEPENDENCY_PIN)
        diagnostic = stable_file(UPLOAD_DIAGNOSTIC, *DIAGNOSTIC_PIN)
        parser = stable_file(UPLOAD_PARSER, *PARSER_PIN)
        stage = 'DESTINATION'
        for path in (DEST_DIAGNOSTIC, DEST_PARSER, EVIDENCE):
            absent(path)
        stage = 'INSTALL'
        install_exact(DEST_DIAGNOSTIC, diagnostic, DIAGNOSTIC_PIN)
        install_exact(DEST_PARSER, parser, PARSER_PIN)
        stage = 'EVIDENCE'
        exact_evidence_root(); evidence_created = True
        stage = 'PROCESS'
        rc, stdout, stderr, state = run_bounded(
            [PYTHON, str(DEST_DIAGNOSTIC), '--approved-current-seven-build-step-logs'],
            600, OUTPUT_LIMIT, ERROR_LIMIT, str(EVIDENCE))
        record('diagnostic.stdout', stdout); record('diagnostic.stderr', stderr)
        record('diagnostic.exit', (str(rc) if isinstance(rc, int) else 'UNAVAILABLE').encode() + b'\n')
        record('diagnostic.state', state.encode() + b'\n')
        if state == 'TEARDOWN':
            raise Stop('TEARDOWN')
        if state != 'COMPLETE' or rc != 0 or stderr:
            raise Stop('OUTPUT')
        stage = 'PARSER'
        parser_rc, parser_out, parser_err, parser_state = run_bounded(
            [PYTHON, str(DEST_PARSER), str(EVIDENCE / 'diagnostic.stdout')],
            30, PARSER_LIMIT, ERROR_LIMIT, str(EVIDENCE))
        record('parser.stdout', parser_out); record('parser.stderr', parser_err)
        record('parser.exit', (str(parser_rc) if isinstance(parser_rc, int) else 'UNAVAILABLE').encode() + b'\n')
        record('parser.state', parser_state.encode() + b'\n')
        if parser_state == 'TEARDOWN':
            raise Stop('TEARDOWN')
        outcome = parse_outcome(parser_out)
        if parser_state != 'COMPLETE' or parser_rc != 0 or parser_err or outcome is None:
            raise Stop('PARSER')
        stage = 'COMPLETE'
        outcome_record = ('|'.join(outcome) + '\n').encode('ascii')
        record('OUTCOME', outcome_record)
        record('RESULT', b'PASS\n')
        print('P8_BUILD_STEP_R8_COMPLETE')
        if outcome[0] == 'CAUSE':
            print('P8_BUILD_STEP_R8_CAUSE=' + outcome[1])
        else:
            print('P8_BUILD_STEP_R8_PREREQ|NAME=' + outcome[1] + '|FIELD=' + outcome[2])
        print('P8_BUILD_STEP_R8_EXIT=0')
        return 0
    except Stop as error:
        stage = error.stage
    except Exception:
        stage = stage if stage in STAGES else 'COMPLETE'
    if evidence_created:
        try:
            record('RESULT', b'FAIL\n')
        except Exception:
            stage = 'EVIDENCE'
    print('P8_BUILD_STEP_R8_FAIL|STAGE=' + stage)
    return 1


if __name__ == '__main__':
    sys.exit(main())
