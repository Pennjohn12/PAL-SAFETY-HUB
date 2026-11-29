"""UNRUN: one new upload-object read binding; separate specific approval required.

Reuse immutable, pinned transport definitions, not the consumed configuration.
No managed-bucket write, upload, build, deployment, deletion or retry.
"""
import copy
import hashlib
import os
from pathlib import Path
import stat
import sys
import types

BASE = Path('/home/jvpanettiere/.pal-p8-sdk14-source-read-88df789/package8-sdk14-source-read-grants.py')
BASE_SIZE = 12712
BASE_SHA = '3186421650637887bd12838dbff2c366dcc0ab01cf79a86b934f4293f99cc5ed'
ROOT = Path('/home/jvpanettiere/.pal-p8-script-policy-source-read-7b4d549')
FILE = 'package8-script-policy-source-read.py'
SOURCE = {'bucket': 'gcf-v2-uploads-353920863212.us-central1.cloudfunctions.appspot.com',
          'object': 'bc7c6a68-37be-4942-9a81-ff71e787d6c7.zip', 'generation': '1792497439828624'}
ZIP_SIZE = 154004
ZIP_SHA = 'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6'
ZIP_MD5 = 'e3UtszZC1GuaJ+8fw5CWAg=='
PRIOR_POLICY_SHA = '80f0fd9a85793e1797b9bcb4c9e2aa71af7f50927a176410266b8ecaae995fa1'
TITLE = 'pal_p8_script_policy_upload_exact_source'


def require(value):
    if not value:
        raise ValueError('INVALID')


def configure(raw):
    require(len(raw) == BASE_SIZE and hashlib.sha256(raw).hexdigest() == BASE_SHA)
    module = types.ModuleType('immutable_source_read_definitions')
    exec(compile(raw, str(BASE), 'exec'), module.__dict__)
    # Capture the old exact binding before changing the target configuration.
    prior_binding = module.binding('upload')
    module.ROOT, module.FILE = ROOT, FILE
    module.TARGETS = {'upload': (SOURCE['bucket'], (SOURCE['object'],))}
    original_binding = module.binding
    module.load_pinned_dependencies = module.load

    def binding(target):
        result = original_binding(target)
        result['condition']['title'] = TITLE
        return result

    def propose(value, target, policy):
        result = module.storage_policy(value, target, policy)
        # Whole-policy/etag drift is a stop, never permission to rebase a grant.
        require(hashlib.sha256(module.canonical(result)).hexdigest() == PRIOR_POLICY_SHA)
        require([b for b in result['bindings'] if module.MEMBER in b['members']] == [prior_binding])
        require(not any(b.get('condition', {}).get('title') == TITLE for b in result['bindings']))
        result['version'] = 3
        result['bindings'].append(binding(target))
        return module.storage_policy(result, target, policy)

    def load():
        review, upload, policy, context, transport = module.load_pinned_dependencies()
        review.SOURCE = copy.deepcopy(SOURCE)
        review.ZIP_SIZE, review.ZIP_SHA, review.ZIP_MD5 = ZIP_SIZE, ZIP_SHA, ZIP_MD5
        return review, upload, policy, context, transport

    module.binding, module.propose, module.load = binding, propose, load
    return module


def load_base_bytes():
    require(BASE.resolve(strict=True) == BASE and BASE.parent.resolve(strict=True) == BASE.parent)
    parent = BASE.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.getuid()
            and stat.S_IMODE(parent.st_mode) == 0o700)
    fd = os.open(BASE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and stat.S_IMODE(before.st_mode) == 0o600 and before.st_size == BASE_SIZE)
        raw = os.read(fd, BASE_SIZE + 1)
        after = os.fstat(fd)
        require(all(getattr(before, key) == getattr(after, key) for key in
                    ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')))
        return raw
    finally:
        os.close(fd)


def main():
    if sys.argv[1:] != ['--grant-exact-source-read-once']:
        print('P8_POLICY_SOURCE_READ_STOP|ARGUMENT')
        return 1
    try:
        configured = configure(load_base_bytes())
    except Exception:
        print('P8_POLICY_SOURCE_READ_STOP|PROVENANCE')
        return 1
    return configured.main()


if __name__ == '__main__':
    sys.exit(main())
