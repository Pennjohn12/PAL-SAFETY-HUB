"""Approved two-GET metadata shape diagnosis; no validation relaxation or mutation."""
import http.client
import os
import ssl

PREFIX = 'provenance-shape-141db25-r02-'
PROVENANCE = ('resolvedStorageSource', 'resolvedRepoSource', 'resolvedStorageSourceManifest',
              'resolvedConnectedRepository', 'resolvedGitSource', 'fileHashes')
SOURCE = ('storageSource', 'repoSource', 'storageSourceManifest', 'connectedRepository', 'gitSource')
STORAGE = ('bucket', 'object', 'generation', 'sourceFetcher')


def kind(value):
    return {type(None): 'null', dict: 'object', list: 'array', str: 'string',
            bool: 'boolean', int: 'integer', float: 'number'}.get(type(value), 'invalid')


def shape(container, key, known, plan):
    present = key in container
    value = container.get(key)
    result = {'present': present, 'type': kind(value),
              'sha256': plan.digest(value) if present else None}
    if type(value) is dict:
        result['fields'] = {name: {'present': name in value, 'type': kind(value.get(name))}
                            for name in known}
        result['unknownKeyCount'] = len(set(value) - set(known))
    return result


def collect(io, require, stage=lambda value: None):
    stage('FUNCTION_GET')
    function = io.api('cloudfunctions.googleapis.com', '/v2/' + io.plan.FUNCTION)
    stage('FUNCTION_BINDING')
    require(type(function) is dict and function.get('name') == io.plan.FUNCTION)
    config = function.get('buildConfig')
    require(type(config) is dict)
    name = io.plan.resource(config.get('build'), 'builds')
    stage('BUILD_GET')
    build = io.api('cloudbuild.googleapis.com', '/v1/' + name)
    stage('BUILD_SCHEMA')
    require(type(build) is dict)
    # This is a format diagnosis, not release validation. Report name agreement
    # without suppressing provenance shape if metadata uses an alias or differs.
    name_match = False
    try:
        name_match = io.plan.resource(build.get('name'), 'builds') == name
    except Exception:
        pass
    stage('SHAPE')
    result = {'functionBuildSource': shape(config, 'source', SOURCE, io.plan),
              'functionBuildSourceProvenance': shape(config, 'sourceProvenance', PROVENANCE, io.plan),
              'buildSource': shape(build, 'source', SOURCE, io.plan),
              'buildSourceProvenance': shape(build, 'sourceProvenance', PROVENANCE, io.plan),
              'linkedBuildSha256': io.plan.digest(name),
              'buildName': {'present': 'name' in build, 'type': kind(build.get('name')),
                            'canonicalMatch': name_match}}
    for parent, child, label in ((build, 'source', 'buildStorageSource'),
                                 (config, 'source', 'functionStorageSource')):
        value = parent.get(child)
        if type(value) is dict:
            result[label] = shape(value, 'storageSource', STORAGE, io.plan)
    provenance = build.get('sourceProvenance')
    if type(provenance) is dict:
        result['resolvedStorageSource'] = shape(provenance, 'resolvedStorageSource', STORAGE, io.plan)
    return result


def main(reader):
    record = {'status': 'STOP', 'stage': 'LOCAL', 'http': [], 'retryAllowed': False,
              'buildPerformed': False, 'fullChainVerified': False}
    io = None
    try:
        base, flow, upload, transport, payload = reader.load()
        io = base.CloudIO(flow, upload, transport)
        def save(name, value):
            reader.require(name in ('attempt.claim', 'result.json'))
            base.directory(reader.ROOT)
            raw = flow.plan.canonical(value) + b'\n'
            reader.require(len(raw) <= 32768)
            fd = os.open(reader.ROOT / (PREFIX + name),
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                reader.require(stream.write(raw) == len(raw))
                stream.flush(); os.fsync(stream.fileno())
        io.save = save
        original_api = io.api
        def get_only(host, path, body=None, method='GET'):
            reader.require(method == 'GET' and body is None and io.http < 2)
            reader.require(host in ('cloudfunctions.googleapis.com', 'cloudbuild.googleapis.com'))
            return original_api(host, path, body, method)
        io.api = get_only
        def http_once(host, path, body, headers, method):
            reader.require(method == 'GET' and body is None)
            item = {'stage': io.observation, 'httpStatus': None}
            record['http'].append(item)
            connection = http.client.HTTPSConnection(host, timeout=30, context=ssl.create_default_context())
            try:
                connection.request('GET', path, None, headers)
                response = connection.getresponse(); item['httpStatus'] = response.status
                raw = response.read(2097153)
                reader.require(response.status == 200 and len(raw) <= 2097152)
                return {}, raw
            finally:
                connection.close()
        upload.http_once = http_once
        record['stage'] = 'CLAIM'
        io.claim({'readOnlyProvenanceShape': True, 'maximumGets': 2})
        record['stage'] = 'COLLECT'
        record['shape'] = collect(io, reader.require, lambda value: record.update(stage=value))
        record.update(status='SHAPE_READ_PASS', stage='COMPLETE')
    except Exception:
        record['reason'] = 'FIXED_READ_OR_SCHEMA_STOP'
    finally:
        if io is not None:
            record.update(cli=io.cli, httpGets=io.http)
            io.token = None
    try:
        save('result.json', record)
    except Exception:
        record = {'status': 'STOP', 'stage': 'EVIDENCE', 'retryAllowed': False}
    import json
    print('P8_PROVENANCE_SHAPE|' + json.dumps(record, sort_keys=True, separators=(',', ':')))
    return 0 if record['status'] == 'SHAPE_READ_PASS' else 1
