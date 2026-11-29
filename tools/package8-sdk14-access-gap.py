"""Unrun narrow read-only proposal: project grants + seven FAILED configurations.

No service-agent describe, bucket guess, credentials export, writes or build.
Reuses the preserved, byte-pinned transport; never invokes a historical main.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-access-gap-40291c9')
PRIOR_ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-restricted-preflight-66ffca2')
PRIOR_FILE = 'package8-sdk14-final-preflight.py'
PRIOR_BYTES = 14683
PRIOR_SHA = '32e7dc7e50e7bad57bf9928bd897295dc930ad00dadddea4929f8301daf7283a'
PROJECT = 'pal-safety-hub-staging'
ACCOUNT = 'jvpanettiere@gmail.com'
NUMBER = '353920863212'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
PRIOR_IAM_SHA = '6bffcdf9c51ec6982260f3913d9408f0599385e1352082b5a2482bc9d6d5b44b'
PRIOR_FUNCTION_SHAS = (
    '3c3ef516f193499dd4c7d6e331c1dc85cfb5830901484f65f31517e82d61b2eb',
    'f723509d68f511ba1103f00d7aecf29fb65430bce8c2ca91c1d768d0a8e45655',
    '5a06db330f0b32e204f55edca390e70ede4e70a7df9f91b123a6fb0d1b278c48',
    'a8e12b73405a239eaf191c5ed1bd55fbd8af806dcac97653af0cc5db4894d849',
    '4c778d701d98df0dd416671e2b87d487ac9ff81cace6055ca1bc58edad074fdf',
    'ebec070bb4a5c10c876bea0ce386654c4f8efe7c5e461e852126eae3e8fe50ca',
    'aa822278703e71bcef0b0d0fb1399242299ec47675f377f4d269224ce34e6200',
)


def require(ok):
    if not ok:
        raise ValueError('INVALID')


def directory(path):
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)


def load_dependencies():
    directory(ROOT)
    require({p.name for p in ROOT.iterdir()} == {'package8-sdk14-access-gap.py'})
    directory(PRIOR_ROOT)
    path = PRIOR_ROOT / PRIOR_FILE
    require(path.resolve(strict=True) == path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and stat.S_IMODE(before.st_mode) == 0o600 and before.st_size == PRIOR_BYTES)
        raw = os.read(fd, PRIOR_BYTES + 1)
        after = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        require(all(getattr(before, k) == getattr(after, k) for k in fields)
                and len(raw) == PRIOR_BYTES and hashlib.sha256(raw).hexdigest() == PRIOR_SHA)
    finally:
        os.close(fd)
    prior = types.ModuleType('pinned_prior_preflight')
    exec(compile(raw, PRIOR_FILE, 'exec'), prior.__dict__)
    context, transport = prior.load_dependencies()
    transport.ROOT = ROOT
    return prior, context, transport


def parse(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            require(key not in out)
            out[key] = value
        return out
    def invalid_constant(_):
        raise ValueError('INVALID')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)


def field_status(value, path, expected):
    """Fixed classifications only; never return an observed arbitrary value."""
    for key in path.split('.'):
        if type(value) is not dict:
            return 'INVALID'
        if key not in value:
            return 'ABSENT'
        value = value[key]
    if type(value) is not type(expected):
        return 'INVALID'
    if type(expected) is dict and any(type(k) is not str or type(v) is not str for k, v in value.items()):
        return 'INVALID'
    return 'MATCH' if value == expected else 'MISMATCH'


def function_summary(context, ordinal, value):
    name = context.NAMES[ordinal - 1]
    # Exact identity/state/time and the same historical hash projection.
    record, flags = context.function_record(value, name)
    expected = {
        'environment': 'GEN_2', 'state': 'FAILED',
        'buildConfig.runtime': 'nodejs22', 'buildConfig.entryPoint': name,
        'buildConfig.environmentVariables': {'GOOGLE_NODE_RUN_SCRIPTS': ''},
        'labels.firebase-functions-codebase': 'employee-link-v1',
        'labels.deployment-tool': 'cli-firebase', 'labels.deployment-callable': 'true',
        'serviceConfig.serviceAccountEmail': context.RUNTIME,
        'serviceConfig.environmentVariables.PAL_EMPLOYEE_LINK_ACTIVATION_MODE': 'disabled',
        'serviceConfig.environmentVariables.PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT': context.RUNTIME,
        'serviceConfig.availableMemory': '256Mi', 'serviceConfig.availableCpu': '1',
        'serviceConfig.timeoutSeconds': 30, 'serviceConfig.maxInstanceCount': 1,
        'serviceConfig.minInstanceCount': 0, 'serviceConfig.maxInstanceRequestConcurrency': 1,
        'serviceConfig.ingressSettings': 'ALLOW_ALL',
    }
    sha = context.digest(record)
    checks = {path: field_status(value, path, wanted) for path, wanted in expected.items()}
    # Presence checks are observations, not proof of deployment acceptance.
    for path, empty in [('eventTrigger', {}), ('serviceConfig.secretEnvironmentVariables', []),
                        ('serviceConfig.secretVolumes', [])]:
        checks[path] = field_status(value, path, empty)
    return {'sha256': sha, 'priorProjectionMatches': sha == PRIOR_FUNCTION_SHAS[ordinal - 1],
            'state': flags['state'], 'checks': checks, 'releaseReady': False}


def iam_summary(prior, context, value):
    bindings = context.policy(value)
    summary = {}
    for label, (_, expected_role) in prior.AGENTS.items():
        grants = context.roles(bindings, 'serviceAccount:' + prior.agent_email(label))
        summary[label] = {
            'requiredUnconditionalPresent': any(g == {'role': expected_role, 'condition': None} for g in grants),
            'requiredConditionalCount': sum(g['role'] == expected_role and g['condition'] is not None for g in grants),
            'otherBindingCount': sum(g['role'] != expected_role for g in grants),
            'bindingsSha256': context.digest(grants),
        }
    sha = context.digest(bindings)
    return {'sha256': sha, 'priorProjectionMatches': sha == PRIOR_IAM_SHA,
            'agents': summary, 'effectiveAuthorityVerified': False, 'releaseReady': False}


def queries(context):
    items = [('PROJECT_IAM', ['projects', 'get-iam-policy', PROJECT])]
    items += [('FUNCTION_' + str(i + 1), ['functions', 'describe', name, '--gen2', '--region=us-central1'])
              for i, name in enumerate(context.NAMES)]
    return [(label, [GCLOUD, *args, '--project=' + PROJECT, '--account=' + ACCOUNT, '--format=json'])
            for label, args in items]


def main():
    if sys.argv[1:] != ['--read-only-access-gap']:
        print('P8_ACCESS_GAP_STOP|ARGUMENT')
        return 1
    stage = 'PROVENANCE'
    try:
        prior, context, transport = load_dependencies()
        stage = 'ACCOUNT'
        require(transport.command([GCLOUD, 'auth', 'list', '--filter=status:ACTIVE', '--format=value(account)',
                                   '--project=' + PROJECT], 256) == (ACCOUNT + '\n').encode())
        stage = 'CONTEXT'
        context.require_standard_context(parse(transport.command([GCLOUD, 'config', 'list',
            '--project=' + PROJECT, '--account=' + ACCOUNT, '--format=json'], 2097152)))
        stage = 'PROJECT'
        project = parse(transport.command([GCLOUD, 'projects', 'describe', PROJECT,
            '--project=' + PROJECT, '--account=' + ACCOUNT, '--format=json'], 2097152))
        require(type(project) is dict and project.get('projectId') == PROJECT
                and str(project.get('projectNumber')) == NUMBER and project.get('lifecycleState') == 'ACTIVE')
        print('P8_ACCESS_GAP_SESSION_PASS')
        failures = 0
        for label, args in queries(context):
            phase = 'COMMAND'
            try:
                raw = transport.command(args, 2097152)
                phase = 'SCHEMA'
                value = parse(raw)
                result = (iam_summary(prior, context, value) if label == 'PROJECT_IAM'
                          else function_summary(context, int(label.split('_')[1]), value))
                print('P8_ACCESS_GAP_RECORD|' + label + '|' + json.dumps(result, sort_keys=True, separators=(',', ':')))
            except Exception:
                failures += 1
                print('P8_ACCESS_GAP_FAIL|' + label + '|' + phase)
        print('P8_ACCESS_GAP_INCOMPLETE=EFFECTIVE_AUTHORITY_SOURCE_SCOPE_REPOSITORY_PROVISIONING_BUILD_RELEASE')
        print('P8_ACCESS_GAP_' + ('OBSERVATIONS_COMPLETE' if failures == 0 else 'STOP|PARTIAL'))
        return 1 if failures else 0
    except Exception:
        print('P8_ACCESS_GAP_STOP|' + stage)
        return 1


if __name__ == '__main__':
    sys.exit(main())
