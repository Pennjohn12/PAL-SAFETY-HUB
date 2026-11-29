"""UNRUN upload-only boundary. Requires explicit transfer/token/POST/PUT approval.

No Function PATCH, build, IAM, source download, cleanup or retry. Credentials and
signed URL stay in memory. An ambiguous PUT is preserved, never repeated.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import types
from urllib.parse import parse_qsl, unquote, urlsplit

ROOT = Path('/home/jvpanettiere/.pal-p8-sdk14-source-upload-a42fda1')
FILE = 'package8-sdk14-source-upload.py'
PROJECT = 'pal-safety-hub-staging'
ACCOUNT = 'jvpanettiere@gmail.com'
NUMBER = '353920863212'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
ROLE = Path('/home/jvpanettiere/.pal-p8-sdk14-global-role-review-9245a68/package8-sdk14-agent-role-review.py')
ROLE_SHA = '24bf5ff5942d402eb5156ca9eb20d6cb40480f10bd53363e46553208e38631df'
ZIP_SIZE = 153824
ZIP_SHA = '57492250653291819b2c02d778defb5f25797c8299106e7deae85845f7e8a30c'
SOURCE_SHA = 'e8f065697bb00ffcbd649d569a7d2b449eaca063401c5ede1b8bf0fc7c243a22'
API_HOST = 'cloudfunctions.googleapis.com'
API_PATH = '/v2/projects/' + PROJECT + '/locations/us-central1/functions:generateUploadUrl'
CAP = 65536


def require(ok):
    if not ok:
        raise ValueError('INVALID')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def parse(raw):
    def pairs(items):
        require(len({k for k, _ in items}) == len(items))
        return dict(items)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: require(False))


def read_pinned(path, size, digest):
    require(path.resolve(strict=True) == path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and stat.S_IMODE(before.st_mode) == 0o600 and before.st_size == size)
        raw = os.read(fd, size + 1); after = os.fstat(fd)
        require(all(getattr(before, k) == getattr(after, k) for k in
                    ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))
                and len(raw) == size and hashlib.sha256(raw).hexdigest() == digest)
        return raw
    finally:
        os.close(fd)


def load():
    raw = read_pinned(ROLE, 5814, ROLE_SHA)
    role = types.ModuleType('pinned_role_definitions')
    exec(compile(raw, str(ROLE), 'exec'), role.__dict__)
    helper, context, transport = role.load_dependencies()
    helper.directory(ROOT)
    require({p.name for p in ROOT.iterdir()} == {FILE, 'source.zip'})
    payload = read_pinned(ROOT / 'source.zip', ZIP_SIZE, ZIP_SHA)
    transport.ROOT = ROOT
    return context, transport, payload


def save(name, value):
    require(name in ('attempt.claim', 'upload-receipt.json'))
    raw = canonical(value) + b'\n'
    require(len(raw) <= CAP)
    fd = os.open(ROOT / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        require(stream.write(raw) == len(raw)); stream.flush(); os.fsync(stream.fileno())


def upload_target(value):
    """Trust only the exact authenticated API's returned pair, not guessed buckets.

This binds the returned object to its signed Google Storage URL. It does not
establish consumer-project bucket ownership, UBLA or future managed-copy names.
"""
    require(type(value) is dict and set(value) == {'uploadUrl', 'storageSource'})
    source = value['storageSource']
    require(type(source) is dict and {'bucket', 'object'} <= set(source) <= {'bucket', 'object', 'generation'})
    bucket, obj = source['bucket'], source['object']
    require(type(bucket) is str and re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,220}[a-z0-9]', bucket)
            and '..' not in bucket)
    require(type(obj) is str and 1 <= len(obj) <= 512 and re.fullmatch(r'[A-Za-z0-9_./-]+', obj)
            and all(p not in ('', '.', '..') for p in obj.split('/')) and obj.endswith('.zip'))
    require('generation' not in source or type(source['generation']) is str and source['generation'] == '0')
    url = value['uploadUrl']
    require(type(url) is str and 1 <= len(url) <= 16384 and all(33 <= ord(c) <= 126 for c in url))
    parts = urlsplit(url)
    require(parts.scheme == 'https' and not parts.fragment and not parts.username and not parts.password
            and parts.port is None and parts.netloc in ('storage.googleapis.com', bucket + '.storage.googleapis.com'))
    expected = '/' + bucket + '/' + obj if parts.netloc == 'storage.googleapis.com' else '/' + obj
    require(unquote(parts.path, errors='strict') == expected and not re.search(r'%(?![0-9a-fA-F]{2})', parts.path))
    entries = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True, max_num_fields=8)
    query = dict(entries)
    require(len(query) == len(entries) and all(v and len(v) <= 8192 for v in query.values()))
    if set(query) == {'GoogleAccessId', 'Expires', 'Signature'}:
        require(re.fullmatch(r'[1-9][0-9]{0,11}', query['Expires']))
    else:
        require(set(query) == {'X-Goog-Algorithm', 'X-Goog-Credential', 'X-Goog-Date', 'X-Goog-Expires',
                               'X-Goog-SignedHeaders', 'X-Goog-Signature'}
                and query['X-Goog-Algorithm'] == 'GOOG4-RSA-SHA256'
                and query['X-Goog-SignedHeaders'] in ('host', 'content-type;host')
                and re.fullmatch(r'[1-9][0-9]{0,5}', query['X-Goog-Expires'])
                and 0 < int(query['X-Goog-Expires']) <= 604800
                and re.fullmatch(r'[0-9]{8}T[0-9]{6}Z', query['X-Goog-Date'])
                and re.fullmatch(r'[0-9a-f]+', query['X-Goog-Signature']))
    return parts.netloc, parts.path + '?' + parts.query, {'bucket': bucket, 'object': obj}


def http_once(host, path, body, headers, method):
    # http.client has no redirects/proxy inheritance/retry. TLS verifies host/cert.
    connection = http.client.HTTPSConnection(host, timeout=30, context=ssl.create_default_context())
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        pairs = response.getheaders()
        require(len(pairs) <= 100 and sum(len(k) + len(v) for k, v in pairs) <= CAP)
        values = {}
        for key, value in pairs:
            values.setdefault(key.lower(), []).append(value)
        raw = response.read(CAP + 1)
        require(len(raw) <= CAP and response.status == 200)
        return values, raw
    finally:
        connection.close()


def upload_receipt(headers, body, source, payload):
    require(body == b'' and len(headers.get('x-goog-generation', [])) == 1
            and len(headers.get('etag', [])) == 1)
    generation = headers['x-goog-generation'][0]
    require(type(generation) is str and re.fullmatch(r'[1-9][0-9]{0,19}', generation))
    # MD5 is the XML simple-upload transport check, NOT the security identity.
    require(headers['etag'][0] == '"' + hashlib.md5(payload).hexdigest() + '"')
    return {'status': 'P8_SOURCE_UPLOAD_RECEIPT_PASS', 'storageSource': {**source, 'generation': generation},
            'zipBytes': len(payload), 'zipSha256': hashlib.sha256(payload).hexdigest(),
            'reviewedSourceArchiveSha256': SOURCE_SHA, 'responseChecksumMatched': True,
            'generationFromPutResponse': True, 'independentObjectReadback': False,
            'sourceAccessGranted': False, 'managedCopyVerified': False, 'buildReady': False,
            'deploymentPerformed': False}


def main():
    if sys.argv[1:] != ['--upload-reviewed-source-once']:
        print('P8_SOURCE_UPLOAD_STOP|ARGUMENT'); return 1
    phase = 'PROVENANCE'; post_attempts = 0; put_attempts = 0
    try:
        context, transport, payload = load()
        phase = 'CLAIM'; save('attempt.claim', {'attemptConsumed': True})
        phase = 'ACCOUNT'
        require(transport.command([GCLOUD, 'auth', 'list', '--filter=status:ACTIVE', '--format=value(account)',
                                   '--project=' + PROJECT], 256) == (ACCOUNT + '\n').encode())
        def read(args):
            return parse(transport.command([GCLOUD, *args, '--project=' + PROJECT, '--account=' + ACCOUNT,
                                            '--format=json'], CAP))
        phase = 'CONTEXT'
        config = read(['config', 'list']); context.require_standard_context(config)
        for section in ('storage', 'functions'):
            require(type(config.get(section, {})) is dict and not config.get(section, {}))
        phase = 'PROJECT'
        project = read(['projects', 'describe', PROJECT])
        require(type(project) is dict and project.get('projectId') == PROJECT
                and str(project.get('projectNumber')) == NUMBER and project.get('lifecycleState') == 'ACTIVE')
        phase = 'TOKEN'
        token_raw = transport.command([GCLOUD, 'auth', 'print-access-token', '--account=' + ACCOUNT,
                                       '--project=' + PROJECT], 16384)
        require(token_raw.endswith(b'\n') and re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,16382}\n', token_raw))
        token = token_raw[:-1].decode('ascii')
        print('P8_SOURCE_UPLOAD_PREFLIGHT_PASS')
        phase = 'GENERATE'; post_attempts += 1
        _, response = http_once(API_HOST, API_PATH, b'{"environment":"GEN_2"}',
                                {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}, 'POST')
        token = None; token_raw = None
        phase = 'SIGNED_TARGET'
        host, path, source = upload_target(parse(response)); response = None
        phase = 'PUT'; put_attempts += 1
        headers, body = http_once(host, path, payload, {'Content-Type': 'application/zip',
                                                      'Content-Length': str(len(payload))}, 'PUT')
        path = None
        phase = 'RECEIPT'
        receipt = upload_receipt(headers, body, source, payload)
        save('upload-receipt.json', receipt)
        print('P8_SOURCE_UPLOAD_RECORD|' + canonical(receipt).decode('ascii'))
        print('P8_SOURCE_UPLOAD_COMPLETE'); return 0
    except Exception:
        print('P8_SOURCE_UPLOAD_STOP|' + phase)
        print('P8_SOURCE_UPLOAD_ATTEMPTS|POST=' + str(post_attempts) + '|PUT=' + str(put_attempts))
        print('P8_SOURCE_UPLOAD_PRESERVE_NO_RETRY'); return 1


if __name__ == '__main__':
    sys.exit(main())
