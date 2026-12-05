"""Observe only three executable entry-file metadata records; execute nothing."""
import os
import re
import shutil
import stat
import sys

TOOLS = ('node', 'firebase', 'pnpm')
PATH = re.compile(r'/(?:usr|opt|google|home/jvpanettiere)/[A-Za-z0-9_./+-]+\Z')


def metadata(info, uid):
    if not 0 <= info.st_size <= 9223372036854775807 or not 0 <= info.st_uid <= 4294967295:
        raise ValueError('schema')
    flags = (
        'REGULAR' if stat.S_ISREG(info.st_mode) else 'NONREGULAR',
        'OWNER_OK' if info.st_uid in (0, uid) else 'OWNER_OTHER',
        'WRITABLE' if info.st_mode & 0o022 else 'WRITE_OK',
        'EXECUTABLE' if info.st_mode & 0o111 else 'NONEXECUTABLE',
        'SIZE_OK' if 0 < info.st_size <= 268435456 else 'SIZE_OUTSIDE',
    )
    return '|'.join((*flags, f'MODE_{stat.S_IMODE(info.st_mode):o}', f'BYTES_{info.st_size}'))


def inspect(command):
    if command not in TOOLS:
        raise ValueError('tool')
    found = shutil.which(command)
    if not found:
        return 'NOT_FOUND'
    path = os.path.realpath(found)
    if not PATH.fullmatch(path):
        return 'PATH_OUTSIDE'
    # lstat reads inode metadata only; do not open or read executable contents.
    return metadata(os.lstat(path), os.getuid())


def main():
    if len(sys.argv) != 1:
        print('P8_TOOL_METADATA_STOP')
        return 1
    results = []
    for command in TOOLS:
        try:
            result = inspect(command)
        except Exception:
            result = 'STAT_STOP'
        results.append('P8_TOOL_METADATA|' + command + '|' + result)
    print('\n'.join(results))
    print('P8_TOOL_METADATA_DIAGNOSTIC_COMPLETE')
    return 0


if __name__ == '__main__':
    sys.exit(main())
