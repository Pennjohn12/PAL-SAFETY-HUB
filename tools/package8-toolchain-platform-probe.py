"""Fixed platform and executable-path observation; no processes, contents or network."""
import os
import re
import shutil
import sys

PATH = re.compile(r'/(?:usr|opt|google|home/jvpanettiere)/[A-Za-z0-9_./+-]{1,500}\Z')


def platform_records(system, machine, libc):
    if system != 'Linux' or machine not in ('x86_64', 'aarch64'):
        raise ValueError('platform')
    if not isinstance(libc, str) or not re.fullmatch(r'glibc [0-9]{1,2}\.[0-9]{1,3}', libc):
        raise ValueError('libc')
    return ['P8_PLATFORM|Linux|' + machine, 'P8_LIBC|' + libc.replace(' ', '|')]


def executable_record(name):
    if name not in ('firebase', 'gcloud', 'python3', 'bash', 'timeout'):
        raise ValueError('name')
    found = shutil.which(name)
    if not found:
        return 'P8_EXEC_PATH|' + name + '|NOT_FOUND'
    resolved = os.path.realpath(found)
    return 'P8_EXEC_PATH|' + name + '|' + (resolved if PATH.fullmatch(resolved) else 'OUTSIDE')


def main():
    try:
        if len(sys.argv) != 1:
            raise ValueError('arguments')
        info = os.uname()
        records = platform_records(info.sysname, info.machine, os.confstr('CS_GNU_LIBC_VERSION'))
        records += [executable_record(name) for name in ('firebase','gcloud','python3','bash','timeout')]
        print('\n'.join(records))
        print('P8_PLATFORM_OBSERVATION_COMPLETE')
        return 0
    except Exception:
        print('P8_PLATFORM_OBSERVATION_STOP')
        return 1


if __name__ == '__main__':
    sys.exit(main())
