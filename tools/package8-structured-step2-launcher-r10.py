"""One-shot fixed-output launcher for the Package 8 R13 routed build-log diagnosis."""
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
UPLOAD_DIAG = HOME / 'package8-routed-build-log-diagnosis-bfd4dcf-r13.py'
UPLOAD_PARSER = HOME / 'package8-routed-build-log-parser-bfd4dcf-r13.py'
DEST_DIAG = HOME / 'pal-p8-routed-build-log-diagnosis-bfd4dcf-r13.py'
DEST_PARSER = HOME / 'pal-p8-routed-build-log-parser-bfd4dcf-r13.py'
EVIDENCE = HOME / '.pal-p8-routed-build-log-bfd4dcf-r13'
R9 = HOME / 'pal-p8-build-step-diagnostic-b615c95-r9.py'
DIAG_PIN = (9046, 'f1d6a4b2e2ed15dbce0261b8c638fe2c213f57aac1838e6007c74f86e313f880')
PARSER_PIN = (2680, '98321738678875e1ede53453bbcb4519beac15255b4df3fb63549ec8981bbebc')
R9_PIN = (32114, '432c954a5a0ce54c2f1d3d881ab16ff20de625b03cc1b8a838fc89b1973d730c')
STAGES = {'PROVENANCE', 'DESTINATION', 'INSTALL', 'EVIDENCE', 'PROCESS',
          'OUTPUT', 'PARSER', 'TEARDOWN', 'COMPLETE'}
CAUSES = {
    'LOCKFILE_CONFIG_MISMATCH', 'BAD_PM_VERSION', 'INSTALL_SCRIPTS_DISABLED',
    'FUNCTIONS_FRAMEWORK_MISSING', 'DEPENDENCY_ENGINE',
    'DEPENDENCY_RESOLUTION', 'REGISTRY_NETWORK', 'RESOURCE_LIMIT',
    'FILESYSTEM_PERMISSION', 'PNPM_INSTALL_FAILED', 'PNPM_PRUNE_FAILED',
}
GAPS = {
    'LOG_COMMAND_FAILED', 'LOG_TIMEOUT', 'LOG_CAPPED', 'LOG_TEARDOWN_FAILED',
    'LOGGING_NONE', 'EMPTY_OUTPUT', 'OUTPUT_INVALID', 'OVERSIZED_LINE',
}
BUILD_LEVEL = CAUSES | {'MULTIPLE_KNOWN_ERROR_TOKENS', 'NO_KNOWN_ERROR_TOKEN'}
ROUTES = {'DEFAULT_LEGACY', 'LEGACY', 'GCS_ONLY', 'CLOUD_LOGGING_ONLY', 'NONE'}


class Stop(Exception):
    def __init__(self, stage):
        super().__init__(stage)
        self.stage = stage if stage in STAGES else 'COMPLETE'


def stable(path, pin):
    path = Path(path)
    if path.parent != HOME or path.resolve(strict=True) != path:
        raise Stop('PROVENANCE')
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
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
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


def install(path, data, pin):
    try:
        write_new(path, data)
    except Exception:
        raise Stop('INSTALL')
    stable(path, pin)


def group_absent(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return True
    except Exception:
        return False
    return False


def stop_group(proc):
    if group_absent(proc.pid):
        return True
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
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
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if group_absent(proc.pid):
                return True
            time.sleep(0.05)
    return group_absent(proc.pid)


def bounded(args, seconds, out_limit, err_limit):
    proc = None
    try:
        proc = subprocess.Popen(args, cwd=str(HOME), env={
            'HOME': str(HOME), 'PATH': '/usr/bin:/bin',
            'CLOUDSDK_CONFIG': str(HOME / '.config/gcloud'),
            'CLOUDSDK_PYTHON': PYTHON, 'CLOUDSDK_CORE_DISABLE_PROMPTS': '1',
            'CLOUDSDK_CORE_DISABLE_FILE_LOGGING': 'true',
        }, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True)
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ, 'out')
        selector.register(proc.stderr, selectors.EVENT_READ, 'err')
        buffers = {'out': bytearray(), 'err': bytearray()}
        deadline = time.monotonic() + seconds
        while selector.get_map():
            if time.monotonic() >= deadline:
                if not stop_group(proc):
                    raise Stop('TEARDOWN')
                raise Stop('PROCESS')
            for key, _ in selector.select(0.1):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                target = buffers[key.data]
                target.extend(chunk)
                if len(buffers['out']) > out_limit or len(buffers['err']) > err_limit:
                    if not stop_group(proc):
                        raise Stop('TEARDOWN')
                    raise Stop('OUTPUT')
        rc = proc.wait(timeout=5)
        if not group_absent(proc.pid):
            stop_group(proc)
            raise Stop('TEARDOWN')
        return rc, bytes(buffers['out']), bytes(buffers['err'])
    except Stop:
        raise
    except Exception:
        if proc is not None and not stop_group(proc):
            raise Stop('TEARDOWN')
        raise Stop('PROCESS')
    finally:
        if proc is not None:
            if proc.stdout: proc.stdout.close()
            if proc.stderr: proc.stderr.close()


def main():
    stage = 'PROVENANCE'
    try:
        diag = stable(UPLOAD_DIAG, DIAG_PIN)
        parser = stable(UPLOAD_PARSER, PARSER_PIN)
        stable(R9, R9_PIN)
        stage = 'DESTINATION'
        for path in (DEST_DIAG, DEST_PARSER, EVIDENCE):
            absent(path)
        stage = 'INSTALL'
        install(DEST_DIAG, diag, DIAG_PIN)
        install(DEST_PARSER, parser, PARSER_PIN)
        stage = 'EVIDENCE'
        os.mkdir(EVIDENCE, 0o700)
        evidence_stat = EVIDENCE.stat()
        if (EVIDENCE.resolve(strict=True) != EVIDENCE
                or not stat.S_ISDIR(evidence_stat.st_mode)
                or evidence_stat.st_uid != os.getuid()
                or stat.S_IMODE(evidence_stat.st_mode) != 0o700):
            raise Stop('EVIDENCE')
        record = EVIDENCE / 'diagnostic.record'
        stage = 'PROCESS'
        rc, out, err = bounded([PYTHON, str(DEST_DIAG), '--approved-one-routed-build-log'], 180, 4096, 1)
        if rc != 0 or err or not out.endswith(b'\n'):
            raise Stop('OUTPUT')
        write_new(record, out)
        stage = 'PARSER'
        prc, pout, perr = bounded([PYTHON, str(DEST_PARSER), str(record)], 30, 256, 1)
        if prc != 0 or perr:
            raise Stop('PARSER')
        lines = pout.decode('ascii', errors='strict').splitlines()
        match = re.fullmatch(
            r'P8_R13_(GAP|BUILD_LEVEL)=([A-Z0-9_]+)(?:\|ROUTE=([A-Z0-9_]+))?',
            lines[0]) if len(lines) == 1 else None
        if (not match or (match.group(1) == 'GAP'
                          and (match.group(2) not in GAPS or match.group(3) not in ROUTES))
                or (match.group(1) == 'BUILD_LEVEL'
                    and (match.group(2) not in BUILD_LEVEL or match.group(3) not in ROUTES))):
            raise Stop('PARSER')
        stage = 'COMPLETE'
        print('P8_R13_LAUNCHER_COMPLETE')
        print(lines[0])
        print('P8_R13_LAUNCHER_EXIT=0')
        return 0
    except Stop as exc:
        print('P8_R13_LAUNCHER_FAIL|STAGE=' + exc.stage)
        return 1
    except Exception:
        print('P8_R13_LAUNCHER_FAIL|STAGE=' + stage)
        return 1


if __name__ == '__main__':
    sys.exit(main())
