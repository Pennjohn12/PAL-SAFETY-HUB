"""Pure local access-plan validator. No IAM executor or effective-access claim.

Source evidence must be independently collected/reviewed before this is used.
A caller-supplied digest is an integrity binding, not proof of approval/origin.
"""
import hashlib
import json
import re

PROJECT = 'pal-safety-hub-staging'
BUILDER = 'pal-staging-p8-build@' + PROJECT + '.iam.gserviceaccount.com'
MEMBER = 'serviceAccount:' + BUILDER
WORKER_RESOURCE = 'projects/' + PROJECT + '/serviceAccounts/' + BUILDER
REPOSITORY = 'projects/' + PROJECT + '/locations/us-central1/repositories/pal-p8-build-artifacts'
CALLER = 'user:jvpanettiere@gmail.com'
SOURCE_ARCHIVE = 'e8f065697bb00ffcbd649d569a7d2b449eaca063401c5ede1b8bf0fc7c243a22'


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def binding(resource, role, member=MEMBER, condition=None):
    return {'resource': resource, 'role': role, 'member': member, 'condition': condition}


def expected_bindings(source_evidence, evidence_sha256, caller_actas_missing):
    """Return exact proposed tuples; never grant access or accept a URL/prefix.

Generation stays in evidence, NOT a claimed IAM condition attribute. Object-name
access covers versions of that name; generation/content must also bind the build.
Object-type conditions do not grant bucket listing, even via objectViewer.
"""
    require(type(caller_actas_missing) is bool, 'ACTAS_DECISION')
    require(type(source_evidence) is dict and set(source_evidence) ==
            {'project', 'sourceArchiveSha256', 'objects'}, 'SOURCE_SCHEMA')
    require(source_evidence['project'] == PROJECT and
            source_evidence['sourceArchiveSha256'] == SOURCE_ARCHIVE, 'SOURCE_BINDING')
    objects = source_evidence['objects']
    require(type(objects) is list and 1 <= len(objects) <= 16, 'SOURCE_COUNT')
    seen = set()
    grouped = {}
    for item in objects:
        require(type(item) is dict and set(item) ==
                {'bucket', 'object', 'generation', 'bucketProjectNumber', 'uniformBucketAccess'}, 'OBJECT_SCHEMA')
        require(item['bucketProjectNumber'] == '353920863212' and
                item['uniformBucketAccess'] is True, 'BUCKET_SCOPE')
        bucket, obj, generation = item['bucket'], item['object'], item['generation']
        # Deliberately bounded subset; unexpected legitimate names require review.
        require(type(bucket) is str and re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,220}[a-z0-9]', bucket), 'BUCKET_NAME')
        require(type(obj) is str and 1 <= len(obj) <= 512 and
                re.fullmatch(r'[A-Za-z0-9_./-]+', obj) and
                all(part not in ('', '.', '..') for part in obj.split('/')), 'OBJECT_NAME')
        require(type(generation) is str and re.fullmatch(r'[1-9][0-9]{0,19}', generation), 'GENERATION')
        require((bucket, obj) not in seen, 'DUPLICATE_OBJECT')
        seen.add((bucket, obj))
        grouped.setdefault(bucket, []).append('projects/_/buckets/' + bucket + '/objects/' + obj)
    require(type(evidence_sha256) is str and re.fullmatch(r'[0-9a-f]{64}', evidence_sha256)
            and hashlib.sha256(canonical(source_evidence)).hexdigest() == evidence_sha256, 'EVIDENCE_PIN')
    result = [binding('projects/' + PROJECT, 'roles/logging.logWriter'),
              binding(REPOSITORY, 'roles/artifactregistry.writer')]
    for bucket, names in sorted(grouped.items()):
        exact_names = ' || '.join('resource.name == "' + name + '"' for name in sorted(names))
        result.append(binding('projects/_/buckets/' + bucket, 'roles/storage.objectViewer', condition={
            'title': 'p8-reviewed-source-objects',
            'expression': 'resource.type == "storage.googleapis.com/Object" && (' + exact_names + ')'}))
    if caller_actas_missing:
        result.append(binding(WORKER_RESOURCE, 'roles/iam.serviceAccountUser', member=CALLER))
    return result


def verify_plan(candidate, source_evidence, evidence_sha256, caller_actas_missing):
    expected = expected_bindings(source_evidence, evidence_sha256, caller_actas_missing)
    require(type(candidate) is list and canonical(candidate) == canonical(expected), 'ACCESS_DELTA')
    return {'status': 'LOCAL_ACCESS_PLAN_PASS', 'bindingCount': len(expected),
            'sourceEvidenceSha256': evidence_sha256,
            'planSha256': hashlib.sha256(canonical(expected)).hexdigest(),
            'effectiveAuthorityVerified': False, 'sourceOriginVerified': False,
            'repositoryCompatibilityVerified': False, 'mutationAuthorized': False,
            'releaseReady': False}
