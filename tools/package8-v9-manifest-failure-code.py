"""Read only the consumed v9 failure code; never print evidence contents."""
import os
import stat
import sys

ROOT = '/home/jvpanettiere/.pal-p8-inventory-evidence-v9-ed7ca0f'
NAMES = {'STARTED', 'stage', 'stdout', 'stderr', 'diagnostic.raw', 'diagnostic', 'result', 'cleanup'}
CODES = ('MANIFEST_SORT', 'MANIFEST_CUT', 'MANIFEST_LABEL_SET',
         'P7_IAM_AGGREGATE', 'P7_BINDING_AGGREGATE', 'MANIFEST_COUNT',
         'MANIFEST_HASH', 'FINAL_HASH', 'INTERNAL_MANIFEST')


def classify(data):
    prefix = b'P7_PROCESSOR_SELF_TEST_PASS\nSESSION_PROJECT_PASS\nPROPOSED_SA_PRESENT\n'
    for code in CODES:
        if data == prefix + ('INVENTORY_FAIL_' + code + '\nINVENTORY_CLEANUP_PASS\n').encode():
            return 'P8_V9_FAILURE_CODE_' + code
    return 'P8_V9_FAILURE_CODE_UNCLASSIFIED'


def read_owned(directory, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid() or info.st_size > limit:
            raise ValueError('file')
        data = os.read(fd, limit + 1)
        if len(data) != info.st_size or len(data) > limit:
            raise ValueError('size')
        return data
    finally:
        os.close(fd)


def main():
    if len(sys.argv) != 1 or os.path.realpath(ROOT) != ROOT:
        raise ValueError('root')
    directory = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid() or set(os.listdir(directory)) != NAMES:
            raise ValueError('directory')
        expected = {
            'STARTED': b'STARTED\n', 'stage': b'COMPLETE\n',
            'result': b'P8_INVENTORY_V9_FAIL\n',
            'diagnostic': b'DIAGNOSTIC_V9_COMPLETE_FAIL_MANIFEST\n',
            'cleanup': b'INVENTORY_EVIDENCE_CLEANUP_PASS\n',
        }
        for name, value in expected.items():
            if read_owned(directory, name, 128) != value:
                raise ValueError('state')
        # Validate bounded regular captures; none are emitted.
        read_owned(directory, 'stderr', 65536)
        read_owned(directory, 'diagnostic.raw', 8192)
        result = classify(read_owned(directory, 'stdout', 65536))
        print(result)
        return int(result.endswith('_UNCLASSIFIED'))
    finally:
        os.close(directory)


if __name__ == '__main__':
    try:
        status = main()
    except Exception:
        print('P8_V9_FAILURE_CODE_STOP')
        status = 1
    sys.exit(status)
