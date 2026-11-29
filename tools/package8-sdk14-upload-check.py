"""Unwired, in-memory check of a Functions-v2 ZIP against frozen SDK14 bytes.

No extraction, network, credentials, writes or downloaded-code execution.
The caller must independently bind the checked bytes to the submitted object
generation and successful build; a CLI hash or this result is not that proof.
"""
import hashlib
import io
import json
from pathlib import Path
import stat
import zipfile

MANIFEST_SHA = 'c17753a4e16883e48c3b995986b4898388dba9e2b92529655e1ce4daea0c1578'
SOURCE_SHA = 'e8f065697bb00ffcbd649d569a7d2b449eaca063401c5ede1b8bf0fc7c243a22'
PREFIX = 'functions-employee-link/'
LIMIT = 4 * 1024 * 1024


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def reviewed_members():
    path = Path(__file__).resolve().parents[1] / 'output/package8-sdk14-disabled-4cc931d/manifest.json'
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == MANIFEST_SHA, 'MANIFEST_PIN')
    manifest = json.loads(raw)
    require(manifest['archiveSha256'] == SOURCE_SHA, 'SOURCE_PIN')
    files = manifest['files']
    require(len(files) == 18 and len({f['path'] for f in files}) == 18, 'MANIFEST_MEMBERS')
    require({f['path'] for f in files if not f['path'].startswith(PREFIX)} == {'firebase.employee-link.staging.json'}, 'MANIFEST_CONFIG')
    return {f['path'][len(PREFIX):]: (f['bytes'], f['sha256']) for f in files if f['path'].startswith(PREFIX)}


def verify_upload(payload):
    require(type(payload) is bytes and 0 < len(payload) <= LIMIT, 'UPLOAD_SIZE')
    expected = reviewed_members()
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            entries = archive.infolist()
            names = [e.filename for e in entries]
            require(len(entries) == len(expected) and len(set(names)) == len(names) and set(names) == set(expected), 'UPLOAD_MEMBERS')
            require(not archive.comment, 'UPLOAD_COMMENT')
            source_hashes = []
            for entry in entries:
                mode = (entry.external_attr >> 16) & 0xffff
                require(stat.S_IFMT(mode) in (0, stat.S_IFREG) and not entry.is_dir(), 'UPLOAD_TYPE')
                require(not entry.flag_bits & 1 and entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), 'UPLOAD_ENCODING')
                require(not entry.comment and not entry.extra, 'UPLOAD_METADATA')
                size, digest = expected[entry.filename]
                require(entry.file_size == size and 0 < size <= LIMIT and entry.compress_size <= LIMIT, 'MEMBER_SIZE')
                with archive.open(entry) as stream:
                    body = stream.read(size + 1)
                require(len(body) == size and hashlib.sha256(body).hexdigest() == digest, 'MEMBER_BYTES')
                source_hashes.append(hashlib.sha1(body).hexdigest())
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, OSError):
        raise ValueError('UPLOAD_FORMAT') from None
    # Reviewed CLI sorts content hashes, not paths; this is NOT the endpoint
    # firebase-functions-hash (which also incorporates environment/secrets).
    cli_source_hash = hashlib.sha1(''.join(sorted(source_hashes)).encode('ascii')).hexdigest()
    return {'status': 'UPLOAD_MEMBERS_PASS', 'members': len(expected),
            'zipSha256': hashlib.sha256(payload).hexdigest(),
            'reviewedSourceArchiveSha256': SOURCE_SHA, 'cliSourceHash': cli_source_hash,
            'buildAttested': False, 'releaseReady': False}


def verify_endpoint_hash(payload, firebase_config_json, expected_config_sha256):
    """CLI-compatible hash from verified bytes and independently reviewed config.

Only the frozen non-kit, two-parameter, no-secret Package 8 backend is supported.
Config must come from a separately reviewed record, never a self-accepted live
response. SHA-1 here is a Firebase cache label, not a security/content proof.
"""
    import re
    require(type(firebase_config_json) is str and 0 < len(firebase_config_json) <= 4096
            and firebase_config_json.isascii(), 'FIREBASE_CONFIG_SCHEMA')
    require(type(expected_config_sha256) is str
            and re.fullmatch('[0-9a-f]{64}', expected_config_sha256), 'FIREBASE_CONFIG_PIN')
    require(hashlib.sha256(firebase_config_json.encode('ascii')).hexdigest() == expected_config_sha256, 'FIREBASE_CONFIG_PIN')

    def no_duplicates(pairs):
        require(len({key for key, _ in pairs}) == len(pairs), 'FIREBASE_CONFIG_DUPLICATE')
        return dict(pairs)

    try:
        config = json.loads(firebase_config_json, object_pairs_hook=no_duplicates)
    except (ValueError, TypeError):
        raise ValueError('FIREBASE_CONFIG_SCHEMA') from None
    require(type(config) is dict and config.get('projectId') == 'pal-safety-hub-staging'
            and set(config) <= {'projectId', 'storageBucket', 'databaseURL', 'locationId'}, 'FIREBASE_CONFIG_SCHEMA')
    require(all(type(v) is str and v and all(32 <= ord(c) <= 126 for c in v) for v in config.values()), 'FIREBASE_CONFIG_SCHEMA')
    require(json.dumps(config, separators=(',', ':'), ensure_ascii=True) == firebase_config_json, 'FIREBASE_CONFIG_CANONICAL')
    upload = verify_upload(payload)
    # Reviewed .env order, then loadFirebaseEnvs order. Neither sort keys nor
    # include FUNCTION_TARGET/LOG_EXECUTION_ID/GOOGLE_CLOUD_QUOTA_PROJECT:
    # those are injected at different stages, not backend hashing inputs.
    environment = {
        'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT': 'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com',
        'PAL_EMPLOYEE_LINK_ACTIVATION_MODE': 'disabled',
        'FIREBASE_CONFIG': firebase_config_json,
        'GCLOUD_PROJECT': 'pal-safety-hub-staging',
    }
    encoded = json.dumps(environment, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    env_hash = hashlib.sha1(encoded).hexdigest()
    secrets_hash = hashlib.sha1(b'{}').hexdigest()
    endpoint_hash = hashlib.sha1((upload['cliSourceHash'] + env_hash + secrets_hash).encode('ascii')).hexdigest()
    return {**upload, 'cliEndpointHash': endpoint_hash,
            'backendEnvironmentSha256': hashlib.sha256(encoded).hexdigest(),
            'firebaseConfigSha256': expected_config_sha256,
            'configurationOriginVerified': False, 'cliExecutionParityVerified': False}
