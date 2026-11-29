"""Diagnose exact private tool versions without cloud queries or raw errors."""
import hashlib
import os
from pathlib import Path
import re
import stat

SOURCE=Path('/home/jvpanettiere/pal-p8-private-readiness-posix-d3f57d5.py')
SOURCE_SHA='0dd38843eec0f34b5610897727c8e4f5b0197b3f100bdee171833b06709d2e97'

def report(namespace):
    namespace['verify_private']()
    for command in ('node','firebase','pnpm'):
        namespace['tool_identity'](command)
    for command in ('node','firebase','pnpm'):
        try:
            raw=namespace['run'](['--version'],256,command)
            value=raw.decode('ascii').strip()
            result=value if re.fullmatch(r'v?[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}',value) else 'OUTPUT_FORMAT_MISMATCH'
        except Exception:
            result='COMMAND_FAILED'
        print('P8_VERSION_DIAGNOSTIC|'+command+'|'+result,flush=True)
    namespace['verify_private']()
    print('P8_VERSION_DIAGNOSTIC_COMPLETE')

def main():
    try:
        if SOURCE.resolve(strict=True)!=SOURCE:raise ValueError('path')
        fd=os.open(SOURCE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            before=os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid() or stat.S_IMODE(before.st_mode) not in (0o600,0o644) or before.st_size!=12273:raise ValueError('metadata')
            body=os.read(fd,12274)
            after=os.fstat(fd)
            signature=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            if signature(before)!=signature(after) or len(body)!=12273 or hashlib.sha256(body).hexdigest()!=SOURCE_SHA:raise ValueError('integrity')
        finally:os.close(fd)
        namespace={'__name__':'p8_version_only'}
        exec(compile(body,'verified-readiness-definitions','exec'),namespace)
        report(namespace)
        return 0
    except Exception:
        print('P8_VERSION_DIAGNOSTIC_STOP')
        return 1

if __name__=='__main__':raise SystemExit(main())
