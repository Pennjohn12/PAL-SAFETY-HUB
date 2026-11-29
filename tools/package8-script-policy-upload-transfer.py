"""Local generation/check only. No transfer, credentials or cloud execution."""
import ast
import hashlib
from pathlib import Path
import sys
import types

HERE = Path(__file__).resolve().parent
RUNNER_SHA = 'f9f8e2c4d46bd0982092909656f8d1f1fe10c48550c98011388cca8ab2d3281a'
RUNNER_SIZE = 2684
ZIP_SHA = 'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6'
ZIP_SIZE = 154004
TEMPLATE_SHA = '26068ec88aa98affa21604a2c85038c4acbe6ccc9389bb20fec88a70658ca91e'


def require(value):
    if not value:
        raise ValueError('TRANSFER_INVALID')


def prepare(raw, payload):
    require(len(raw) == RUNNER_SIZE and hashlib.sha256(raw).hexdigest() == RUNNER_SHA and 13 not in raw)
    require(len(payload) == ZIP_SIZE and hashlib.sha256(payload).hexdigest() == ZIP_SHA)
    path = HERE / 'package8-sdk14-source-upload-transfer.py'
    source = path.read_bytes()
    require(hashlib.sha256(source).hexdigest() == TEMPLATE_SHA)
    template = types.ModuleType('immutable_transfer'); template.__file__ = str(path)
    exec(compile(source, str(path), 'exec'), template.__dict__)
    old_zip_sha, old_zip_size = template.ZIP_SHA, template.ZIP_SIZE
    template.SHA, template.SIZE = RUNNER_SHA, RUNNER_SIZE
    template.ZIP_SHA, template.ZIP_SIZE = ZIP_SHA, ZIP_SIZE
    require(template.NEW_WRITE.count(old_zip_sha) == 1 and template.NEW_WRITE.count(str(old_zip_size)) == 1)
    template.NEW_WRITE = template.NEW_WRITE.replace(old_zip_sha, ZIP_SHA).replace(str(old_zip_size), str(ZIP_SIZE))
    command = template.prepare(raw, payload)
    for old, new, count in (
        ('.pal-p8-sdk14-source-upload-a42fda1', '.pal-p8-script-policy-upload-3139c79', 1),
        ('package8-sdk14-source-upload.py', 'package8-script-policy-upload.py', 1),
        ('P8_SOURCE_UPLOAD_TRANSFER', 'P8_POLICY_UPLOAD_TRANSFER', 4),
    ):
        require(command.count(old) == count)
        command = command.replace(old, new)
    # Read-only pin check of the existing base, before any new path is created.
    anchor = " body=gzip.decompress("
    require(command.count(anchor) == 1)
    check = (" verified(parent/'.pal-p8-sdk14-source-upload-a42fda1'/'package8-sdk14-source-upload.py',"
             "10432,'15060e0a199b2cb077aef73e61d883733f0aaa76a7d3d46a225f8a624e7433ce')\n")
    command = command.replace(anchor, check + anchor)
    ast.parse(command.split('\n', 1)[1].rsplit('P8_POLICY_UPLOAD_TRANSFER\n', 1)[0])
    require('\r' not in command)
    return command


if __name__ == '__main__':
    raw = (HERE / 'package8-script-policy-upload.py').read_bytes()
    payload = (HERE.parent / 'output/package8-script-policy-3139c79/source.zip').read_bytes()
    result = prepare(raw, payload)
    if sys.argv[1:] == ['--check']:
        require(result == prepare(raw, payload))
        for runner, archive in ((raw + b'\r', payload), (raw, payload + b'x'), (b'', payload), (raw, b'')):
            try:
                prepare(runner, archive)
            except ValueError:
                continue
            raise AssertionError('MUTATION_ACCEPTED')
        print('P8_POLICY_UPLOAD_TRANSFER_LOCAL_PASS')
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(result.encode('ascii'))
    else:
        raise SystemExit('ARGUMENT')
