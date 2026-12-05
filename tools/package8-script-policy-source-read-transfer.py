"""Local deterministic command generation only; never transfers or executes."""
import ast
import hashlib
from pathlib import Path
import sys
import types

HERE = Path(__file__).resolve().parent
RUNNER_SHA = '176c7928c30a0c6b102e5fc21859004905e46f6a378704a0102b88b06bb8e07c'
RUNNER_SIZE = 4127
TEMPLATE_SHA = 'cd97f42b23ff16d00eee0524e6bd20174228afe5627ba4f4176534cf432e7671'
PRIOR_CHECK = """ prior=parent/'.pal-p8-sdk14-source-read-88df789'; directory(prior,0o700)
 req({p.name for p in prior.iterdir()}=={'package8-sdk14-source-read-grants.py','attempt.claim','upload-before.json','upload-proposed.json','upload-response.json','upload-after.json','managed-before.json','managed-proposed.json','managed-response.json','managed-after.json','receipt.json'})
 verified(prior/'package8-sdk14-source-read-grants.py',12712,'3186421650637887bd12838dbff2c366dcc0ab01cf79a86b934f4293f99cc5ed')
"""


def require(value):
    if not value:
        raise ValueError('TRANSFER_INVALID')


def prepare(raw):
    require(len(raw) == RUNNER_SIZE and hashlib.sha256(raw).hexdigest() == RUNNER_SHA and 13 not in raw)
    path = HERE / 'package8-sdk14-source-read-transfer.py'
    source = path.read_bytes()
    require(hashlib.sha256(source).hexdigest() == TEMPLATE_SHA)
    template = types.ModuleType('immutable_transfer'); template.__file__ = str(path)
    exec(compile(source, str(path), 'exec'), template.__dict__)
    template.SHA, template.SIZE = RUNNER_SHA, RUNNER_SIZE
    command = template.prepare(raw)
    for old, new, count in (
        ('.pal-p8-sdk14-source-read-88df789', '.pal-p8-script-policy-source-read-7b4d549', 1),
        ('package8-sdk14-source-read-grants.py', 'package8-script-policy-source-read.py', 1),
        ('P8_SOURCE_READ_TRANSFER', 'P8_POLICY_SOURCE_READ_TRANSFER', 4),
        (' body=gzip.decompress', PRIOR_CHECK + ' body=gzip.decompress', 1),
    ):
        require(command.count(old) == count)
        command = command.replace(old, new)
    ast.parse(command.split('\n', 1)[1].rsplit('P8_POLICY_SOURCE_READ_TRANSFER\n', 1)[0])
    require('\r' not in command)
    return command


if __name__ == '__main__':
    raw = (HERE / 'package8-script-policy-source-read.py').read_bytes()
    command = prepare(raw)
    if sys.argv[1:] == ['--check']:
        require(command == prepare(raw))
        for bad in (b'', raw + b'\r', raw.replace(b'bc7c6a68', b'bc7c6a69'),
                    raw.replace(b'pal_p8_script_policy_upload_exact_source', b'wrong_title')):
            try:
                prepare(bad)
            except ValueError:
                continue
            raise AssertionError('MUTATION_ACCEPTED')
        print('P8_POLICY_SOURCE_READ_TRANSFER_LOCAL_PASS')
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(command.encode('ascii'))
    else:
        raise SystemExit('ARGUMENT')
