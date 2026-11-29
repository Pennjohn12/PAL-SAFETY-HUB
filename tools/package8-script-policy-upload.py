"""Unexecuted upload-only successor. Historical upload implementation is immutable."""
import hashlib
import os
from pathlib import Path
import stat
import sys
import types

BASE = Path('/home/jvpanettiere/.pal-p8-sdk14-source-upload-a42fda1/package8-sdk14-source-upload.py')
BASE_SIZE = 10432
BASE_SHA = '15060e0a199b2cb077aef73e61d883733f0aaa76a7d3d46a225f8a624e7433ce'
ROOT = Path('/home/jvpanettiere/.pal-p8-script-policy-upload-3139c79')
FILE = 'package8-script-policy-upload.py'
ZIP_SIZE = 154004
ZIP_SHA = 'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6'
WORKSPACE_SHA = '05620699a388404bbadbfaeb5e78d72ffd622f6df7e038e97be8b542c2b37894'


def require(value):
    if not value:
        raise ValueError('INVALID')


def configure(raw):
    require(len(raw) == BASE_SIZE and hashlib.sha256(raw).hexdigest() == BASE_SHA)
    base = types.ModuleType('immutable_upload_definitions')
    exec(compile(raw, str(BASE), 'exec'), base.__dict__)
    base.ROOT, base.FILE = ROOT, FILE
    base.ZIP_SIZE, base.ZIP_SHA = ZIP_SIZE, ZIP_SHA
    original_receipt = base.upload_receipt

    def receipt(headers, body, source, payload):
        require(len(payload) == ZIP_SIZE and hashlib.sha256(payload).hexdigest() == ZIP_SHA)
        value = original_receipt(headers, body, source, payload)
        # Do not attribute the new ZIP to the obsolete tar archive.
        del value['reviewedSourceArchiveSha256']
        value['reviewedSourceZipSha256'] = ZIP_SHA
        value['reviewedWorkspaceSha256'] = WORKSPACE_SHA
        value['policy'] = 'EXACT_TWO_VERSIONED_SCRIPTS_DENIED_UNKNOWN_SCRIPTS_STRICT'
        return value

    base.upload_receipt = receipt
    return base


def load_base_bytes():
    require(BASE.resolve(strict=True) == BASE)
    fd = os.open(BASE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and stat.S_IMODE(before.st_mode) == 0o600 and before.st_size == BASE_SIZE)
        body = os.read(fd, BASE_SIZE + 1)
        after = os.fstat(fd)
        require(all(getattr(before, k) == getattr(after, k) for k in
                    ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')))
        return body
    finally:
        os.close(fd)


def main():
    if sys.argv[1:] != ['--upload-reviewed-source-once']:
        print('P8_POLICY_UPLOAD_STOP|ARGUMENT')
        return 1
    try:
        base = configure(load_base_bytes())
    except Exception:
        print('P8_POLICY_UPLOAD_STOP|PROVENANCE')
        return 1
    return base.main()


if __name__ == '__main__':
    sys.exit(main())
