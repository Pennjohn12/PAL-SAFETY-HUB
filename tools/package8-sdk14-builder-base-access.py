"""UNRUN two-binding IAM proposal. Requires separate exact mutation approval.

No storage/actAs/token grants, upload, build, deployment, cleanup or retry.
Full policies stay in the protected evidence root, never terminal output.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-builder-base-access-af32143')
FILE = 'package8-sdk14-builder-base-access.py'
PRIOR = Path('/home/jvpanettiere/.pal-p8-sdk14-builder-provision-081d624/package8-sdk14-builder-provision.py')
PRIOR_SIZE = 9603
PRIOR_SHA = 'a74ee35c607da1f551584306fbce610c8a312070e00db0d5f23322a1a47a7bcb'
BUILDER_UID = '117185205415881963141'
PROJECT_POLICY_SHA = '6bcffc54501168a0d8a25ca92fce5085192a5b096492f45632c598da34302cfb'
PROJECT = 'pal-safety-hub-staging'
ACCOUNT = 'jvpanettiere@gmail.com'
BUILDER = 'pal-staging-p8-build@' + PROJECT + '.iam.gserviceaccount.com'
MEMBER = 'serviceAccount:' + BUILDER
TARGETS = {'PROJECT': ('projects/' + PROJECT, 'roles/logging.logWriter'),
           'REPOSITORY': ('projects/' + PROJECT + '/locations/us-central1/repositories/pal-p8-build-artifacts',
                          'roles/artifactregistry.writer')}


def require(ok):
    if not ok:
        raise ValueError('INVALID')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def policy(value):
    """Validate a full policy without dropping conditions, audit settings or etag."""
    require(type(value) is dict and set(value) <= {'version', 'etag', 'bindings', 'auditConfigs'})
    require(type(value.get('etag')) is str and re.fullmatch(r'[A-Za-z0-9+/=_-]{1,256}', value['etag']))
    require(type(value.get('version', 0)) is int and value.get('version', 0) in (0, 1, 3))
    bindings = value.get('bindings', [])
    require(type(bindings) is list and len(bindings) <= 1000)
    seen = set()
    for b in bindings:
        require(type(b) is dict and {'role', 'members'} <= set(b) <= {'role', 'members', 'condition'})
        role = b['role']
        require(type(role) is str and len(role) <= 512 and '_withcond_' not in role and
                re.fullmatch(r'(?:roles/[A-Za-z0-9_.]+|(?:projects|organizations)/[A-Za-z0-9_-]+/roles/[A-Za-z0-9_.]+)', role))
        members = b['members']
        require(type(members) is list and 1 <= len(members) <= 2000
                and all(type(x) is str and 1 <= len(x) <= 1024 for x in members)
                and len(set(members)) == len(members))
        if 'condition' in b:
            condition = b['condition']
            require(value.get('version') == 3 and type(condition) is dict
                    and {'title', 'expression'} <= set(condition) <= {'title', 'expression', 'description', 'location'}
                    and all(type(x) is str and len(x) <= 8192 for x in condition.values())
                    and bool(condition['title']) and bool(condition['expression']))
        key = canonical({'role': role, 'condition': b.get('condition')})
        require(key not in seen); seen.add(key)
    audits = value.get('auditConfigs', [])
    require(type(audits) is list and len(audits) <= 1000)
    for a in audits:
        require(type(a) is dict and set(a) == {'service', 'auditLogConfigs'}
                and type(a['service']) is str and 0 < len(a['service']) <= 512
                and type(a['auditLogConfigs']) is list)
        for item in a['auditLogConfigs']:
            require(type(item) is dict and {'logType'} <= set(item) <= {'logType', 'exemptedMembers'}
                    and item['logType'] in ('ADMIN_READ', 'DATA_WRITE', 'DATA_READ'))
            exemptions = item.get('exemptedMembers', [])
            require(type(exemptions) is list and len(exemptions) <= 2000
                    and all(type(x) is str and 0 < len(x) <= 1024 for x in exemptions))
    return copy.deepcopy(value)


def propose(before, target):
    require(target in TARGETS)
    candidate = policy(before)
    require(not any(MEMBER in b['members'] for b in candidate.get('bindings', [])))
    candidate['version'] = 3 if candidate.get('version') == 3 else 1
    bindings = candidate.setdefault('bindings', [])
    role = TARGETS[target][1]
    existing = [b for b in bindings if b['role'] == role and 'condition' not in b]
    if existing:
        existing[0]['members'].append(MEMBER)
    else:
        bindings.append({'role': role, 'members': [MEMBER]})
    return policy(candidate)


def comparable(value):
    p = policy(value)
    p.pop('etag')
    p['version'] = 3 if p.get('version') == 3 else 1
    for b in p.setdefault('bindings', []):
        b['members'].sort()
    p['bindings'].sort(key=canonical)
    for a in p.setdefault('auditConfigs', []):
        for log in a['auditLogConfigs']:
            log.setdefault('exemptedMembers', []).sort()
        a['auditLogConfigs'].sort(key=canonical)
    p['auditConfigs'].sort(key=canonical)
    return canonical(p)


def verify_after(before, after, target):
    expected = propose(before, target)
    require(comparable(after) == comparable(expected))
    return hashlib.sha256(canonical(policy(after))).hexdigest()


def load_dependencies():
    require(PRIOR.resolve(strict=True) == PRIOR)
    parent = PRIOR.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.getuid()
            and stat.S_IMODE(parent.st_mode) == 0o700)
    fd = os.open(PRIOR, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
                and stat.S_IMODE(s.st_mode) == 0o600 and s.st_size == PRIOR_SIZE)
        raw = os.read(fd, PRIOR_SIZE + 1); t = os.fstat(fd)
        require(all(getattr(s, k) == getattr(t, k) for k in
                    ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))
                and len(raw) == PRIOR_SIZE and hashlib.sha256(raw).hexdigest() == PRIOR_SHA)
    finally:
        os.close(fd)
    prior = types.ModuleType('pinned_resource_definitions')
    exec(compile(raw, str(PRIOR), 'exec'), prior.__dict__)
    prior.ROOT = ROOT; prior.FILE = FILE
    helper, context, transport = prior.load_dependencies()
    return prior, helper, context, transport


def save(name, value):
    require(name in {'attempt.claim', 'project-before.json', 'project-proposed.json', 'project-after.json',
                     'repository-before.json', 'repository-proposed.json', 'repository-after.json'})
    raw = canonical(value) + b'\n'
    require(len(raw) <= 2097152)
    fd = os.open(ROOT / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        require(stream.write(raw) == len(raw)); stream.flush(); os.fsync(stream.fileno())
    require((ROOT / name).resolve(strict=True) == ROOT / name)
    return str(ROOT / name)


def verify_saved(path, expected):
    require(path in (str(ROOT / 'project-proposed.json'), str(ROOT / 'repository-proposed.json')))
    p = Path(path); require(p.resolve(strict=True) == p)
    raw = canonical(expected) + b'\n'
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
                and stat.S_IMODE(s.st_mode) == 0o600 and s.st_size == len(raw))
        observed = os.read(fd, len(raw) + 1); t = os.fstat(fd)
        require(observed == raw and all(getattr(s, k) == getattr(t, k) for k in
                ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')))
    finally:
        os.close(fd)


def main():
    if sys.argv[1:] != ['--grant-builder-base-access-once']:
        print('P8_BASE_ACCESS_STOP|ARGUMENT'); return 1
    phase = 'PROVENANCE'; attempts = 0
    try:
        prior, helper, context, transport = load_dependencies()
        phase = 'ONE_SHOT_CLAIM'
        save('attempt.claim', {'attemptConsumed': True})
        def read(args, fields=None):
            return helper.parse(transport.command(prior.command(args, fields), 2097152))
        phase = 'ACCOUNT'
        require(transport.command([prior.GCLOUD, 'auth', 'list', '--filter=status:ACTIVE',
            '--format=value(account)', '--project=' + PROJECT], 256) == (ACCOUNT + '\n').encode())
        phase = 'CONTEXT'
        config = read(['config', 'list']); context.require_standard_context(config)
        for section in ('artifacts', 'storage', 'iam'):
            require(type(config.get(section, {})) is dict and not config.get(section, {}))
        phase = 'PROJECT'
        p = read(['projects', 'describe', PROJECT], 'projectId,projectNumber,lifecycleState')
        require(type(p) is dict and p.get('projectId') == PROJECT and
                str(p.get('projectNumber')) == prior.NUMBER and p.get('lifecycleState') == 'ACTIVE')
        phase = 'BUILDER'
        sa_query = ['iam', 'service-accounts', 'describe', BUILDER]
        sa_fields = 'name,email,projectId,uniqueId,disabled'
        require(prior.account_record(read(sa_query, sa_fields)) == BUILDER_UID)
        keys_query = ['iam', 'service-accounts', 'keys', 'list', '--iam-account=' + BUILDER, '--managed-by=user']
        require(read(keys_query, 'name,keyType') == [])
        sa_policy_query = ['iam', 'service-accounts', 'get-iam-policy', BUILDER]
        sa_before = read(sa_policy_query); prior.no_direct_bindings(sa_before)
        phase = 'REPOSITORY'
        prior.repository_record(read(['artifacts', 'repositories', 'describe', prior.REPO_ID,
            '--location=us-central1'], 'name,format,mode,kmsKeyName,remoteRepositoryConfig,virtualRepositoryConfig,cleanupPolicies,vulnerabilityScanningConfig'))
        phase = 'POLICIES_BEFORE'
        project_query = ['projects', 'get-iam-policy', PROJECT]
        repo_query = ['artifacts', 'repositories', 'get-iam-policy', prior.REPO_ID, '--location=us-central1']
        project_before = policy(read(project_query))
        require(hashlib.sha256(canonical(project_before)).hexdigest() == PROJECT_POLICY_SHA)
        repo_before = policy(read(repo_query)); prior.no_direct_bindings(repo_before)
        project_proposed = propose(project_before, 'PROJECT')
        repo_proposed = propose(repo_before, 'REPOSITORY')
        save('project-before.json', project_before); save('repository-before.json', repo_before)
        project_file = save('project-proposed.json', project_proposed)
        repo_file = save('repository-proposed.json', repo_proposed)
        print('P8_BASE_ACCESS_PREFLIGHT_PASS')
        phase = 'PROJECT_FILE'; verify_saved(project_file, project_proposed)
        phase = 'PROJECT_SET'; attempts += 1
        transport.command(prior.command(['projects', 'set-iam-policy', PROJECT, project_file]), 2097152)
        phase = 'PROJECT_READBACK'
        project_after = read(project_query)
        project_hash = verify_after(project_before, project_after, 'PROJECT')
        save('project-after.json', project_after)
        print('P8_BASE_ACCESS_PROJECT_GRANT_VERIFIED')
        phase = 'REPOSITORY_FILE'; verify_saved(repo_file, repo_proposed)
        phase = 'REPOSITORY_SET'; attempts += 1
        transport.command(prior.command(['artifacts', 'repositories', 'set-iam-policy', prior.REPO_ID,
            repo_file, '--location=us-central1']), 2097152)
        phase = 'REPOSITORY_READBACK'
        repo_after = read(repo_query)
        repo_hash = verify_after(repo_before, repo_after, 'REPOSITORY')
        save('repository-after.json', repo_after)
        print('P8_BASE_ACCESS_REPOSITORY_GRANT_VERIFIED')
        phase = 'FINAL_PRESERVATION'
        require(canonical(read(project_query)) == canonical(project_after))
        require(prior.account_record(read(sa_query, sa_fields)) == BUILDER_UID)
        require(read(keys_query, 'name,keyType') == [])
        require(canonical(read(sa_policy_query)) == canonical(sa_before))
        print('P8_BASE_ACCESS_RECORD|' + json.dumps({'builderUniqueId': BUILDER_UID,
            'addedBindings': [{'resource': v[0], 'role': v[1], 'member': MEMBER} for v in TARGETS.values()],
            'projectPolicySha256': project_hash, 'repositoryPolicySha256': repo_hash,
            'effectiveAccessVerified': False, 'sourceAccessGranted': False, 'actAsGranted': False,
            'buildReady': False, 'deploymentPerformed': False}, sort_keys=True, separators=(',', ':')))
        print('P8_BASE_ACCESS_COMPLETE'); return 0
    except Exception:
        print('P8_BASE_ACCESS_STOP|' + phase)
        print('P8_BASE_ACCESS_SET_ATTEMPTS|' + str(attempts))
        print('P8_BASE_ACCESS_PRESERVE_NO_RETRY'); return 1


if __name__ == '__main__': sys.exit(main())
