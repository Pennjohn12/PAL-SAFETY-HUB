"""One-shot, evidence-only Package 8 step-2 R6 status-field diagnosis launcher."""
import hashlib
import os
from pathlib import Path
import re
import stat
import sys

HOME = Path('/home/jvpanettiere')
UPLOAD_PARSER = HOME / 'package8-step2-output-parser-7f1f592-r6.py'
DEST_PARSER = HOME / 'pal-p8-step2-parser-7f1f592-r6.py'
SOURCE_EVIDENCE = HOME / '.pal-p8-step2-7f1f592-r2'
RECOVERY_EVIDENCE = HOME / '.pal-p8-step2-recovery-7f1f592-r6'
PARSER_PIN = (9017, '78af69a1bb6e36aca29c431f8cd88e72b7405909ece0d1d1fd0bc7560558c007')
CAUSAL = {
    'DEPENDENCY_ENGINE', 'DEPENDENCY_LOCK', 'DEPENDENCY_RESOLUTION',
    'REGISTRY_NETWORK', 'PACKAGE_MANIFEST', 'RESOURCE_LIMIT',
    'FILESYSTEM_PERMISSION', 'USER_SCRIPT',
}
PARSER_REASONS = {
    'INPUT_TYPE', 'INPUT_SIZE', 'INPUT_ENCODING', 'INPUT_FRAMING', 'LINE_COUNT',
    'HISTORICAL_PREFIX', 'HISTORICAL_FIELDS', 'HISTORICAL_NAME',
    'HISTORICAL_STATE', 'HISTORICAL_PROFILE', 'HISTORICAL_MESSAGES',
    'HISTORICAL_FLAGS', 'HISTORICAL_TIMESTAMPS', 'HISTORICAL_COUNTERS',
    'HISTORICAL_CATEGORY', 'HISTORICAL_TOTAL_PREFIX', 'HISTORICAL_TOTAL_FIELDS',
    'HISTORICAL_TOTAL_VALUES', 'HISTORICAL_TOTAL_CATEGORY',
    'CONTEXT_ACCOUNT', 'CONTEXT_PROJECT', 'CONTEXT_TOKEN',
    'CURRENT_PREFIX', 'CURRENT_FIELDS', 'CURRENT_NAME', 'CURRENT_FUNCTION_GET',
    'CURRENT_BINDING', 'CURRENT_BUILD_GET', 'CURRENT_METADATA', 'CURRENT_LOG_GET',
    'CURRENT_CATEGORY', 'CAUSE_CONSISTENCY', 'TOTAL_PREFIX', 'TOTAL_FIELDS',
    'TOTAL_COUNTS', 'TOTAL_DISPOSITION', 'TERMINAL_STEP2', 'TERMINAL_CAUSE',
}
SOURCE_FILES = {
    'STARTED': 64, 'diagnostic.stdout': 65536, 'diagnostic.stderr': 4096,
    'diagnostic.exit': 32, 'diagnostic.state': 32, 'parser.stdout': 512,
    'parser.stderr': 4096, 'parser.exit': 32, 'parser.state': 32, 'RESULT': 64,
}


class Stop(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        allowed = {'PROVENANCE', 'DESTINATION', 'EVIDENCE'} | PARSER_REASONS
        self.reason = reason if reason in allowed else 'EVIDENCE'


def stable_file(path, size, digest):
    path = Path(path)
    try:
        if path.parent != HOME or path.resolve(strict=True) != path:
            raise Stop('PROVENANCE')
        item = path.lstat()
        if (not stat.S_ISREG(item.st_mode) or stat.S_ISLNK(item.st_mode)
                or item.st_uid != os.getuid() or stat.S_IMODE(item.st_mode) not in (0o600, 0o644)
                or item.st_size != size):
            raise Stop('PROVENANCE')
        data = path.read_bytes()
        after = path.lstat()
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        if (any(getattr(item, field) != getattr(after, field) for field in fields)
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
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, mode)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError('write')
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def exact_item(path, maximum):
    try:
        item = path.lstat()
        if (path.parent != SOURCE_EVIDENCE or path.resolve(strict=True) != path
                or not stat.S_ISREG(item.st_mode) or stat.S_ISLNK(item.st_mode)
                or item.st_uid != os.getuid() or stat.S_IMODE(item.st_mode) != 0o600
                or item.st_size > maximum):
            raise Stop('EVIDENCE')
        data = path.read_bytes()
        after = path.lstat()
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        if (any(getattr(item, field) != getattr(after, field) for field in fields)
                or len(data) != item.st_size):
            raise Stop('EVIDENCE')
        return data
    except Stop:
        raise
    except Exception:
        raise Stop('EVIDENCE')


def preserved_diagnostic():
    try:
        root = SOURCE_EVIDENCE.lstat()
        if (SOURCE_EVIDENCE.resolve(strict=True) != SOURCE_EVIDENCE
                or not stat.S_ISDIR(root.st_mode) or stat.S_ISLNK(root.st_mode)
                or root.st_uid != os.getuid() or stat.S_IMODE(root.st_mode) != 0o700):
            raise Stop('EVIDENCE')
        if {item.name for item in SOURCE_EVIDENCE.iterdir()} != set(SOURCE_FILES):
            raise Stop('EVIDENCE')
        records = {name: exact_item(SOURCE_EVIDENCE / name, maximum)
                   for name, maximum in SOURCE_FILES.items()}
        after = SOURCE_EVIDENCE.lstat()
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_mtime_ns', 'st_ctime_ns')
        if (any(getattr(root, field) != getattr(after, field) for field in fields)
                or {item.name for item in SOURCE_EVIDENCE.iterdir()} != set(SOURCE_FILES)):
            raise Stop('EVIDENCE')
        if (records['STARTED'] != b'STARTED\n' or records['diagnostic.stderr'] != b''
                or records['diagnostic.exit'] != b'0\n' or records['diagnostic.state'] != b'COMPLETE\n'
                or records['RESULT'] != b'FAIL\n'
                or not re.fullmatch(rb'(?:0|1|UNAVAILABLE)\n', records['parser.exit'])
                or not re.fullmatch(rb'(?:COMPLETE|PROCESS|TIMEOUT|OVERFLOW|TEARDOWN)\n', records['parser.state'])):
            raise Stop('EVIDENCE')
        return records['diagnostic.stdout']
    except Stop:
        raise
    except Exception:
        raise Stop('EVIDENCE')


def create_recovery_root():
    try:
        os.mkdir(RECOVERY_EVIDENCE, 0o700)
        item = RECOVERY_EVIDENCE.lstat()
        if (RECOVERY_EVIDENCE.resolve(strict=True) != RECOVERY_EVIDENCE
                or not stat.S_ISDIR(item.st_mode) or stat.S_ISLNK(item.st_mode)
                or item.st_uid != os.getuid() or stat.S_IMODE(item.st_mode) != 0o700):
            raise Stop('EVIDENCE')
        write_new(RECOVERY_EVIDENCE / 'STARTED', b'STARTED\n')
    except Stop:
        raise
    except Exception:
        raise Stop('EVIDENCE')


def record(name, data):
    try:
        path = RECOVERY_EVIDENCE / name
        write_new(path, data)
        item = path.lstat()
        if (path.parent != RECOVERY_EVIDENCE or path.resolve(strict=True) != path
                or not stat.S_ISREG(item.st_mode) or stat.S_ISLNK(item.st_mode)
                or item.st_uid != os.getuid() or stat.S_IMODE(item.st_mode) != 0o600
                or path.read_bytes() != data):
            raise Stop('EVIDENCE')
    except Stop:
        raise
    except Exception:
        raise Stop('EVIDENCE')


def main(argv=None):
    if (sys.argv[1:] if argv is None else argv):
        print('P8_STEP2_R6_FAIL|REASON=PROVENANCE')
        return 1
    root_created = False
    reason = 'PROVENANCE'
    try:
        parser_data = stable_file(UPLOAD_PARSER, *PARSER_PIN)
        absent(DEST_PARSER)
        absent(RECOVERY_EVIDENCE)
        diagnostic = preserved_diagnostic()
        try:
            write_new(DEST_PARSER, parser_data)
            stable_file(DEST_PARSER, *PARSER_PIN)
        except Stop:
            raise
        except Exception:
            raise Stop('DESTINATION')
        create_recovery_root()
        root_created = True
        namespace = {'__name__': 'p8_step2_parser_r6'}
        exec(compile(parser_data, str(DEST_PARSER), 'exec'), namespace)
        category, parser_reason = namespace['parse_record'](diagnostic)
        if category is None:
            raise Stop(parser_reason)
        if category not in CAUSAL or parser_reason != 'PASS':
            raise Stop('EVIDENCE')
        record('CAUSE', (category + '\n').encode('ascii'))
        record('RESULT', b'PASS\n')
        print('P8_STEP2_R6_PASS')
        print('P8_STEP2_R6_CAUSE=' + category)
        print('P8_STEP2_R6_EXIT=0')
        return 0
    except Stop as error:
        reason = error.reason
    except Exception:
        reason = 'EVIDENCE'
    if root_created:
        try:
            record('REASON', (reason + '\n').encode('ascii'))
            record('RESULT', b'FAIL\n')
        except Exception:
            reason = 'EVIDENCE'
    print('P8_STEP2_R6_FAIL|REASON=' + reason)
    return 1


if __name__ == '__main__':
    sys.exit(main())
