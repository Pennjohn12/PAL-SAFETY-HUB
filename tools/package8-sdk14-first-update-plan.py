"""Offline first-update construction and evidence checks. NOT a cloud executor.

Configuration is a deliberate local project-only deployment choice, not a
claimed discovery of Firebase console defaults. Existing validators stay pinned.
Inputs to postchecks must later come from an independently approved collector.
"""
import copy
import hashlib
import json
from pathlib import Path
import re
import types

INITIALIZER_SHA = 'f4e102269309089509b8118bebdbae8823e1966752b2bce02ced4ca8f8a3cee1'
path = Path(__file__).with_name('package8-sdk14-runtime-initialization.py')
raw = path.read_bytes()
if hashlib.sha256(raw).hexdigest() != INITIALIZER_SHA:
    raise ValueError('INITIALIZER_PIN')
init = types.ModuleType('pinned_initialization')
init.__file__ = str(path)
exec(compile(raw, str(path), 'exec'), init.__dict__)
PROJECT = init.contract.PROJECT
NUMBER = '353920863212'
REGION = init.contract.REGION
FIRST = 'createEmployeeLinkPendingV1'
FUNCTION = f'projects/{PROJECT}/locations/{REGION}/functions/{FIRST}'
CONFIG = '{"projectId":"pal-safety-hub-staging"}'
CONFIG_SHA = hashlib.sha256(CONFIG.encode('ascii')).hexdigest()
SOURCE = {'bucket': 'gcf-v2-uploads-353920863212.us-central1.cloudfunctions.appspot.com',
          'object': '3717da35-489c-48d3-b54c-3732a3a91608.zip', 'generation': '1792376087399635'}
MANAGED_BUCKET = 'gcf-v2-sources-353920863212-us-central1'
MANAGED_OBJECT = FIRST + '/function-source.zip'
ZIP_SHA = '57492250653291819b2c02d778defb5f25797c8299106e7deae85845f7e8a30c'
ZIP_SIZE = 153824
ZIP_MD5 = 'NPVi1/S6gddFLOG/Aspqkg=='
IMAGE_PREFIX = f'{REGION}-docker.pkg.dev/{PROJECT}/pal-p8-build-artifacts/'


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def make_request(before, payload):
    """Construct ONE fixed update, never all seven or an IAM operation."""
    require(type(before) is dict and before.get('name') == FUNCTION, 'FIRST_FUNCTION_ONLY')
    require(type(payload) is bytes and len(payload) == ZIP_SIZE
            and hashlib.sha256(payload).hexdigest() == ZIP_SHA, 'EXACT_UPLOADED_ZIP')
    content = init.upload.verify_endpoint_hash(payload, CONFIG, CONFIG_SHA)
    labels = before.get('labels')
    require(type(labels) is dict, 'LABELS')
    body = {'name': FUNCTION,
            'buildConfig': {'source': {'storageSource': copy.deepcopy(SOURCE)},
                            'serviceAccount': init.contract.WORKER,
                            'dockerRepository': init.contract.REPOSITORY},
            'serviceConfig': init.desired_service(FIRST, CONFIG),
            'labels': {**labels, init.contract.HASH_LABEL: content['cliEndpointHash']}}
    request = dict(before=copy.deepcopy(before), body=body, mask=','.join(init.MASK),
                   expected_source=copy.deepcopy(SOURCE), payload=payload,
                   firebase_config_json=CONFIG, expected_config_sha256=CONFIG_SHA)
    init.verify_initialization(**request)
    return request


def verify_fresh_before(request, immediately_before):
    """Local equality check, NOT API compare-and-swap or proof of freshness."""
    require(type(request) is dict and type(immediately_before) is dict, 'FRESH_SCHEMA')
    require(init.same(request['before'], immediately_before), 'BEFORE_DRIFT')
    require(init.same(request, make_request(immediately_before, request['payload'])), 'REQUEST_DRIFT')
    return {'beforeSha256': digest(immediately_before), 'requestSha256': digest(request['body']),
            'apiCompareAndSwap': False, 'deploymentAuthorized': False}


def source(value):
    require(type(value) is dict and set(value) == {'bucket', 'object', 'generation'}, 'SOURCE_SCHEMA')
    require(all(type(v) is str for v in value.values())
            and re.fullmatch(r'[1-9][0-9]{0,19}', value['generation']), 'SOURCE_SCHEMA')
    require(init.same(value, SOURCE) or
            (value['bucket'] == MANAGED_BUCKET and value['object'] == MANAGED_OBJECT), 'SOURCE_SCOPE')
    return value


def storage_source(value):
    require(type(value) is dict and set(value) == {'storageSource'}, 'SOURCE_UNION')
    return source(value['storageSource'])


def resolved_source(value):
    require(type(value) is dict and set(value) <= {'resolvedStorageSource', 'fileHashes'}
            and 'resolvedStorageSource' in value, 'PROVENANCE_SCHEMA')
    return source(value['resolvedStorageSource'])


def stamp(value):
    return init.postcheck.legacy.stamp(value)


def resource(value, kind):
    require(type(value) is str and re.fullmatch(
        r'projects/(?:pal-safety-hub-staging|353920863212)/locations/us-central1/'
        + kind + r'/[A-Za-z0-9_-]{1,128}', value), 'RESOURCE_ID')
    # Only the two independently pinned representations of this project alias.
    return value.replace('projects/' + NUMBER + '/', 'projects/' + PROJECT + '/', 1)


def revision_resource(value):
    require(type(value) is str and re.fullmatch(
        r'projects/(?:pal-safety-hub-staging|353920863212)/locations/us-central1/services/'
        + FIRST.lower() + '/revisions/' + FIRST.lower() + r'-[0-9]{5}-[a-z0-9]+', value), 'REVISION_RESOURCE')
    return value.replace('projects/' + NUMBER + '/', 'projects/' + PROJECT + '/', 1)


def image(value):
    require(type(value) is str and value.startswith(IMAGE_PREFIX), 'IMAGE_REPOSITORY')
    require(re.fullmatch(r'[a-z0-9]+(?:[._/-][a-z0-9]+)*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?',
                         value[len(IMAGE_PREFIX):]), 'IMAGE_NAME')
    return value.rsplit(':', 1)[0] if ':' in value else value


def verify_build_chain(request, after, build, managed_metadata, revision, started, completed):
    """Bind source generation/checksum -> successful build -> immutable image.

Metadata MD5 is corroboration of the prior pinned PUT, not a newly downloaded
SHA-256, signed supply-chain attestation or proof of effective IAM confinement.
"""
    verify_fresh_before(request, request['before'])
    require(type(after) is dict and after.get('name') == FUNCTION, 'FUNCTION_BINDING')
    cfg = after.get('buildConfig')
    require(type(cfg) is dict and type(build) is dict, 'BUILD_SCHEMA')
    name = resource(cfg.get('build'), 'builds')
    require(resource(build.get('name'), 'builds') == name
            and build.get('id') == name.rsplit('/', 1)[1]
            and build.get('projectId') == PROJECT and build.get('status') == 'SUCCESS', 'BUILD_BINDING')
    require(build.get('serviceAccount') in {
        init.contract.WORKER, init.contract.WORKER.replace('projects/' + PROJECT + '/', 'projects/' + NUMBER + '/')},
        'BUILD_WORKER')
    require(not build.get('secrets') and not build.get('availableSecrets')
            and not build.get('buildTriggerId'), 'UNEXPECTED_BUILD_AUTHORITY')
    start, end = stamp(started), stamp(completed)
    require(start <= stamp(build.get('createTime')) <= stamp(build.get('startTime'))
            <= stamp(build.get('finishTime')) <= end, 'BUILD_WINDOW')
    resolved = resolved_source(build.get('sourceProvenance'))
    require(init.same(storage_source(build.get('source')), resolved), 'BUILD_SOURCE_BINDING')
    require(init.same(resolved_source(cfg.get('sourceProvenance')), resolved), 'FUNCTION_PROVENANCE_BINDING')
    function_source = storage_source(cfg.get('source'))
    require(init.same(function_source, SOURCE) or init.same(function_source, resolved), 'FUNCTION_SOURCE_BINDING')
    if init.same(resolved, SOURCE):
        require(managed_metadata is None, 'UNEXPECTED_MANAGED_METADATA')
        evidence = 'UPLOADED_GENERATION'
    else:
        meta = managed_metadata
        require(type(meta) is dict and meta.get('bucket') == resolved['bucket']
                and meta.get('name') == resolved['object'] and meta.get('generation') == resolved['generation']
                and meta.get('size') == str(ZIP_SIZE) and meta.get('md5Hash') == ZIP_MD5
                and meta.get('contentType') == 'application/zip', 'MANAGED_METADATA')
        require(start <= stamp(meta.get('timeCreated')) <= stamp(build['startTime']), 'MANAGED_COPY_WINDOW')
        evidence = 'MANAGED_GENERATION_METADATA_CHECKSUM'
    results = build.get('results')
    require(type(results) is dict and type(results.get('images')) is list
            and 1 <= len(results['images']) <= 8, 'BUILD_IMAGES')
    built = []
    for entry in results['images']:
        require(type(entry) is dict and type(entry.get('digest')) is str
                and re.fullmatch(r'sha256:[0-9a-f]{64}', entry['digest']), 'IMAGE_DIGEST')
        built.append(image(entry.get('name')) + '@' + entry['digest'])
    require(len(built) == len(set(built)), 'DUPLICATE_IMAGE')
    require(type(revision) is dict, 'REVISION_SCHEMA')
    revision_resource(revision.get('name'))
    require(resource(revision.get('service'), 'services') ==
            f'projects/{PROJECT}/locations/{REGION}/services/{FIRST.lower()}'
            and revision.get('serviceAccount') == init.contract.RUNTIME
            and revision.get('reconciling', False) is False, 'REVISION_BINDING')
    generation = revision.get('generation')
    require(type(generation) is str and re.fullmatch(r'[1-9][0-9]{0,19}', generation)
            and revision.get('observedGeneration') == generation
            and not revision.get('deleteTime') and not revision.get('expireTime'), 'REVISION_STATE')
    conditions = revision.get('conditions')
    require(type(conditions) is list and all(type(c) is dict for c in conditions), 'REVISION_CONDITIONS')
    ready = [c for c in conditions if c.get('type') == 'Ready']
    require(len(ready) == 1 and ready[0].get('state') == 'CONDITION_SUCCEEDED', 'REVISION_READY')
    containers = revision.get('containers')
    require(type(containers) is list and len(containers) == 1 and type(containers[0]) is dict
            and containers[0].get('image') in built, 'REVISION_IMAGE')
    require(start <= stamp(revision.get('createTime')) <= end, 'REVISION_WINDOW')
    return {'build': name, 'resolvedSource': copy.deepcopy(resolved), 'sourceEvidence': evidence,
            'imageSha256': containers[0]['image'].rsplit('@sha256:', 1)[1],
            'downloadedSourceSha256Verified': False, 'signedAttestationVerified': False}


def verify_complete(request, after, run, policy, build, managed_metadata, revision, started, completed):
    chain = verify_build_chain(request, after, build, managed_metadata, revision, started, completed)
    require(type(run) is dict and revision_resource(run.get('latestReadyRevision'))
            == revision_resource(revision.get('name')), 'LIVE_REVISION_BINDING')
    require(revision_resource(run.get('latestCreatedRevision')) == revision_resource(revision['name']),
            'CREATED_REVISION_BINDING')
    require(type(run.get('trafficStatuses')) is list and len(run['trafficStatuses']) == 1
            and type(run['trafficStatuses'][0]) is dict
            and revision_resource(run['trafficStatuses'][0].get('revision')) == revision_resource(revision['name']),
            'TRAFFIC_REVISION_BINDING')
    require(after.get('serviceConfig', {}).get('revision') in
            (revision['name'], revision['name'].rsplit('/', 1)[1]), 'FUNCTION_REVISION_BINDING')
    # Check the immutable serving revision, not just the service's next template.
    template = run.get('template')
    require(type(template) is dict, 'TEMPLATE_SCHEMA')
    for key in ('serviceAccount', 'timeout', 'maxInstanceRequestConcurrency', 'scaling'):
        require(init.same(revision.get(key), template.get(key)), 'REVISION_CONFIG')
    for key in ('volumes', 'vpcAccess', 'serviceMesh'):
        require(not revision.get(key), 'REVISION_OVERRIDE')
    actual = revision['containers'][0]
    require(type(template.get('containers')) is list and len(template['containers']) == 1, 'TEMPLATE_CONTAINERS')
    image_refs = [entry['name'] for entry in build['results']['images']]
    image_refs += [image(entry['name']) + '@' + entry['digest'] for entry in build['results']['images']]
    require(template['containers'][0].get('image') in image_refs, 'TEMPLATE_IMAGE_BINDING')
    for key in ('resources', 'env', 'command', 'args', 'volumeMounts'):
        require(init.same(actual.get(key), template['containers'][0].get(key)), 'REVISION_CONTAINER_CONFIG')
    require(type(policy) is dict and set(policy) <= {'version', 'etag', 'bindings', 'auditConfigs'}
            and policy.get('bindings', []) == [], 'PRIVATE_POLICY')
    # Existing configuration validator expects submitted source, whereas the API
    # may report its resolved managed copy. Only bridge after the chain above.
    config_view = copy.deepcopy(after)
    config_view['buildConfig']['source'] = {'storageSource': copy.deepcopy(SOURCE)}
    # Old validators used location-scoped revision names. Real v2 names include
    # /services/{service}/. Validate all real identities first, then adapt only
    # private copies for their retained runtime/traffic checks; no API evidence is
    # rewritten. The old validators remain unchanged for historical receipts.
    run_view = copy.deepcopy(run)
    short_view = revision_resource(revision['name']).replace('/services/' + FIRST.lower(), '')
    for key in ('latestReadyRevision', 'latestCreatedRevision'):
        run_view[key] = short_view
    run_view['trafficStatuses'][0]['revision'] = short_view
    run_view['name'] = resource(run['name'], 'services')
    config_view['serviceConfig']['service'] = resource(after['serviceConfig']['service'], 'services')
    checked = init.verify_initialized_configuration(request, config_view, run_view,
        {**copy.deepcopy(policy), 'bindings': []}, started, completed, 'private')
    return {'status': 'LOCAL_FIRST_UPDATE_EVIDENCE_MATCH', 'configuration': checked['configuration'],
            **chain, 'liveEvidenceVerified': False, 'effectiveIamConfinementVerified': False,
            'releaseReady': False, 'deploymentAuthorized': False, 'nextFunctionAuthorized': False}
