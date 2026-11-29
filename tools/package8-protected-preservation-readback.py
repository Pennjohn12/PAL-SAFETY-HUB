"""UNRUN: one separately approved preservation snapshot; no build or update.

Reuse pinned snapshot/normalization definitions, never their mutation entry points.
The first updated target is excluded from equality, not freshly re-attested here.
"""
import hashlib
import http.client
import os
from pathlib import Path
import re
import ssl
import sys
import time
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
HERE = ROOT/'preservation-restored-85a1aea'
READER = ROOT/'provider-effective-313a3db/package8-corrected-readback.py'
READER_PIN = (6287, '39c25856c7988cc54242ccaef2f582a3327e6e9877578d27ee4864f468e5adfd')
PREFIX = 'readonly-preservation-restored-85a1aea-'
CAP = 2097152
OBSERVATIONS = frozenset(('LOCAL ACCOUNT CONTEXT PROJECT TOKEN projectPolicy repositoryPolicy builder runtime '
    'repository FUNCTIONS_INVENTORY RUN_CENTRAL RUN_EAST builderKeys builderPolicy runtimeKeys runtimePolicy '
    'uploadBucket managedBucket UPLOAD_IAM MANAGED_IAM sourceMetadata').split())
STEPS = frozenset(('PREFLIGHT CLAIM CLI_SCOPE CLI_COMMAND CLI_COMPLETE CLI_JSON CLI_JSON_COMPLETE '
    'HTTPS_SCOPE HTTPS_TRANSPORT HTTPS_STATUS HTTPS_SIZE HTTPS_COMPLETE HTTPS_JSON HTTPS_JSON_COMPLETE '
    'SNAPSHOT_RETURNED COMPARE').split())


def attribution(observation, step):
    """Never stringify an exception or arbitrary metadata, even on malformed IO."""
    return {'observation': observation if type(observation) is str and observation in OBSERVATIONS else 'LOCAL',
            'processing': step if type(step) is str and step in STEPS else 'PREFLIGHT'}


def require(ok):
    if not ok: raise ValueError('PRESERVATION_INVALID')


def expected_commands(base, flow):
    """Exact ordered session + existing snapshot command surface, no discovery."""
    p, a = base.PROJECT, base.ACCOUNT
    def read(args, fields=None):
        return [base.GCLOUD, *args, '--project='+p, '--account='+a,
                '--format='+('json('+fields+')' if fields else 'json')]
    commands = [
        [base.GCLOUD, 'auth', 'list', '--filter=status:ACTIVE', '--format=value(account)', '--project='+p],
        read(['config', 'list']),
        read(['projects', 'describe', p], 'projectId,projectNumber,lifecycleState'),
        [base.GCLOUD, 'auth', 'print-access-token', '--account='+a, '--project='+p],
        read(['projects', 'get-iam-policy', p]),
        read(['artifacts', 'repositories', 'get-iam-policy', 'pal-p8-build-artifacts', '--location=us-central1']),
        read(['iam', 'service-accounts', 'describe', flow.grants.BUILDER]),
        read(['iam', 'service-accounts', 'describe', flow.plan.init.contract.RUNTIME]),
        read(['artifacts', 'repositories', 'describe', 'pal-p8-build-artifacts', '--location=us-central1']),
        read(['functions', 'list', '--regions=us-central1,us-east1']),
        read(['run', 'services', 'list', '--platform=managed', '--region=us-central1']),
        read(['run', 'services', 'list', '--platform=managed', '--region=us-east1']),
    ]
    for email in (flow.grants.BUILDER, flow.plan.init.contract.RUNTIME):
        commands += [read(['iam', 'service-accounts', 'keys', 'list', '--iam-account='+email, '--managed-by=user']),
                     read(['iam', 'service-accounts', 'get-iam-policy', email])]
    for target in ('upload', 'managed'):
        commands.append(read(['storage', 'buckets', 'describe', 'gs://'+flow.grants.TARGETS[target][0], '--raw'],
                             flow.SOURCE_REVIEW.BUCKET_FIELDS))
    source = flow.plan.SOURCE
    commands.append(read(['storage', 'objects', 'describe',
                          'gs://'+source['bucket']+'/'+source['object']+'#'+source['generation'], '--raw'],
                         flow.SOURCE_REVIEW.OBJECT_FIELDS))
    require(len(commands) == 19)
    return commands


def compare(flow, preflight, snapshot):
    baseline = preflight.get('protected')
    require(type(baseline) is dict and set(baseline) == flow.SNAPSHOT_KEYS)
    require(all(type(v) is str and re.fullmatch('[0-9a-f]{64}', v) for v in baseline.values()))
    current = flow.protected(snapshot)
    require(flow.plan.init.same(baseline, current))
    target = next(f for f in snapshot['FUNCTIONS_INVENTORY'] if f.get('name') == flow.plan.FUNCTION)
    target_record, flags = flow.context.function_record(target, flow.plan.FIRST)
    require(flags['state'] == 'ACTIVE' and all(flags[k] for k in ('node22','codebase','runtimeIdentity','disabled')))
    # Exactly the one expected new service. The protected projection preserves
    # every other service and all six sibling Functions; it excludes this target.
    require(sum(s.get('metadata', {}).get('name') == flow.plan.FIRST.lower()
                for s in snapshot['RUN_CENTRAL']) == 1)
    return {'protectedProjectionSha256': flow.plan.digest(current),
            'currentTargetSelectedMetadataSha256': flow.plan.digest(target_record),
            'targetActiveDisabledMetadataOnly': True,
            'projectionEntries': len(current), 'sixSiblingFunctionsUnchanged': True,
            'selectedNonP8InventoryUnchanged': True, 'selectedBuildAuthorityUnchanged': True}


def execute(reader, base, flow, upload, transport, payload):
    record = {'status': 'STOP', 'stage': 'SAVED_PREFLIGHT', 'retryAllowed': False,
              'buildPerformed': False, 'deploymentAuthorized': False, 'nextFunctionAuthorized': False,
              'package8Complete': False, 'releaseReady': False, 'targetFreshlyReverified': False,
              'independentImageAttestationVerified': False}
    io = base.CloudIO(flow, upload, transport)
    step = 'PREFLIGHT'
    start = time.monotonic()
    commands = expected_commands(base, flow)
    paths = ['/storage/v1/b/'+flow.grants.TARGETS[t][0]+'/iam?optionsRequestedPolicyVersion=3'
             for t in ('upload', 'managed')]
    old_command, old_http = transport.command, upload.http_once

    def bounded_command(args, cap):
        nonlocal step
        step = 'CLI_SCOPE'
        require(time.monotonic()-start < 900 and 1 <= io.cli <= 19)
        require(args == commands[io.cli-1] and 0 < cap <= CAP)
        step = 'CLI_COMMAND'
        raw = old_command(args, cap)
        step = 'CLI_COMPLETE'
        return raw

    original_read, original_api = io.read, io.api
    def read(args, fields=None):
        nonlocal step
        try:
            value = original_read(args, fields)
        except Exception:
            if step == 'CLI_COMPLETE': step = 'CLI_JSON'
            raise
        step = 'CLI_JSON_COMPLETE'
        return value

    def api(host, path, body=None, method='GET'):
        nonlocal step
        step = 'HTTPS_SCOPE'
        try:
            value = original_api(host, path, body, method)
        except Exception:
            if step == 'HTTPS_COMPLETE': step = 'HTTPS_JSON'
            raise
        step = 'HTTPS_JSON_COMPLETE'
        return value
    io.read, io.api = read, api

    def get_only(host, path, body, headers, method):
        nonlocal step
        step = 'HTTPS_SCOPE'
        require(time.monotonic()-start < 900 and method == 'GET' and body is None)
        require(host == 'storage.googleapis.com' and 1 <= io.http <= 2 and path == paths[io.http-1])
        step = 'HTTPS_TRANSPORT'
        connection = http.client.HTTPSConnection(host, timeout=30, context=ssl.create_default_context())
        try:
            connection.request('GET', path, None, headers)
            response = connection.getresponse()
            step = 'HTTPS_STATUS'
            require(response.status == 200)
            step = 'HTTPS_SIZE'
            raw = response.read(CAP+1); require(len(raw) <= CAP)
            step = 'HTTPS_COMPLETE'
            return {}, raw
        finally:
            connection.close()

    def save(name, value):
        require(name in ('attempt.claim', 'result.json')); base.directory(ROOT)
        raw = flow.plan.canonical(value)+b'\n'; require(len(raw) <= 32768)
        fd = os.open(ROOT/(PREFIX+name), os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            require(stream.write(raw) == len(raw)); stream.flush(); os.fsync(stream.fileno())

    io.save = save
    transport.command, upload.http_once = bounded_command, get_only
    try:
        preflight = upload.parse(reader.read_private(ROOT/'preflight.json'))
        request = flow.plan.make_request(preflight['before'], payload)
        require(flow.plan.init.same(preflight['body'], request['body']) and preflight['mask'] == request['mask'])
        require(type(preflight.get('protected')) is dict and set(preflight['protected']) == flow.SNAPSHOT_KEYS
                and all(type(v) is str and re.fullmatch('[0-9a-f]{64}', v) for v in preflight['protected'].values()))
        record['stage'] = 'CLAIM'
        step = 'CLAIM'
        io.claim({'readOnlyPreservation': True, 'targetExcludedFromFreshAttestation': flow.plan.FUNCTION})
        record['stage'] = 'SNAPSHOT'
        snapshot = io.snapshot()
        step = 'SNAPSHOT_RETURNED'
        require(io.cli == 19 and io.http == 2 and io.patch_attempts == 0)
        record['stage'] = 'COMPARE'
        step = 'COMPARE'
        record.update(compare(flow, preflight, snapshot), status='SELECTED_PRESERVATION_METADATA_ONLY')
    except Exception:
        # No backend/error/schema value or raw IAM/environment content escapes.
        record['reason'] = 'PRESERVATION_CHECK_FAILED'
    finally:
        record.update(attribution(io.observation, step))
        record['cliCommands'], record['httpsGets'] = io.cli, io.http
        io.token = None
        transport.command, upload.http_once = old_command, old_http
    try:
        save('result.json', record)
    except Exception:
        record = {'status': 'STOP', 'stage': 'EVIDENCE', 'retryAllowed': False}
    print('P8_PRESERVATION_RESULT|'+flow.plan.canonical(record).decode('ascii'))
    return 0 if record['status'] == 'SELECTED_PRESERVATION_METADATA_ONLY' else 1


def main(argv=None):
    try:
        require((sys.argv[1:] if argv is None else argv) == ['--preservation-once'])
        require(Path(__file__) == HERE/'package8-protected-preservation-readback.py')
        # The transfer preflight separately pins this runner before invocation.
        # Bootstrap only the already reviewed reader; no historical main runs.
        import stat
        for directory in (ROOT, HERE, READER.parent):
            s = directory.lstat()
            require(directory.resolve(strict=True) == directory and stat.S_ISDIR(s.st_mode)
                    and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700)
        require({p.name for p in HERE.iterdir()} == {'package8-protected-preservation-readback.py'})
        fd = os.open(READER, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            a = os.fstat(fd)
            require(READER.resolve(strict=True) == READER and stat.S_ISREG(a.st_mode)
                    and a.st_uid == os.getuid() and stat.S_IMODE(a.st_mode) == 0o600 and a.st_size == READER_PIN[0])
            raw = os.read(fd, READER_PIN[0]+1); b = os.fstat(fd)
            require((len(raw), hashlib.sha256(raw).hexdigest()) == READER_PIN and all(
                getattr(a, k) == getattr(b, k) for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        finally:
            os.close(fd)
        reader = types.ModuleType('p8_preservation_reader'); reader.__file__ = str(READER)
        exec(compile(raw, str(READER), 'exec'), reader.__dict__)
        args = reader.load()
    except Exception:
        print('P8_PRESERVATION_STOP|LOCAL'); return 1
    try:
        return execute(reader, *args)
    except Exception:
        print('P8_PRESERVATION_STOP|EXECUTION'); return 1


if __name__ == '__main__': sys.exit(main())
