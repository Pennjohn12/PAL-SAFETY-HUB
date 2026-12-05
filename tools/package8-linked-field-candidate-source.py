"""In-memory candidate source closure only. No archive writes, SDK or manager."""
import hashlib
import json
from pathlib import Path
import posixpath
import re

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = 'PAL_CONTROL/PACKAGE_8_DISABLED_CURRENT_SOURCE_MANIFEST.json'
MANIFEST_SHA = '62c3e2eb1013ac2b9fce03ee28eb481738c6f3bb1c21b5ca20e53752770348e0'
DEPENDENCY_PINS = {
    'package.json': 'd2a7bc51d10d06766b462273f0c5e6b5c3aa688ae616b5f9792b0bac0f0fe419',
    'pnpm-lock.yaml': '15d0c1745b658d311c4b3d41662af450f93843871b4a102fbd1e9527fba0e48a',
    'pnpm-workspace.yaml': '05620699a388404bbadbfaeb5e78d72ffd622f6df7e038e97be8b542c2b37894',
}
EXTERNAL = {'node:crypto', 'firebase-admin', 'firebase-admin/firestore', 'firebase-admin/auth',
            'firebase-admin/storage', 'firebase-functions/v2/https', 'firebase-functions/params'}
NEW_NAMES = ['getLinkedEmployeeFieldRecordV1', 'changeIncidentReviewerV1', 'listLinkedEmployeeFieldHistoryV1']
REQUIRE = re.compile(r'''\brequire\s*\(\s*(['"])([^'"\r\n]+)\1\s*\)''')
ENTRY = b"""'use strict';
// LOCAL TEN-ENDPOINT CANDIDATE; not the configured source/main or deployed code.
const base = require('./index');
const admin = require('./firebase-admin-compat');
const {onCall, HttpsError} = require('firebase-functions/v2/https');
const {defineString} = require('firebase-functions/params');
const {createLinkedFieldCallableCandidate,createLinkedFieldHistoryCatalogCallableCandidate,createLinkedFieldSubmissionCallableCandidate} = require('./linked-field/linked-field-callable-candidate');
const activation = defineString('PAL_EMPLOYEE_LINK_ACTIVATION_MODE');
const options = {onCall, HttpsError,
  db: admin.firestore(), authApi: admin.auth(), Timestamp: admin.firestore.Timestamp,
  FieldValue: admin.firestore.FieldValue, now: () => Math.floor(Date.now()/1000),
  readActivationMode: () => activation.value(),
  serviceAccount: 'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
const added = createLinkedFieldCallableCandidate(options);
const catalog = createLinkedFieldHistoryCatalogCallableCandidate(options);
const submission = createLinkedFieldSubmissionCallableCandidate(options);
module.exports = Object.freeze({...base, ...added, ...catalog, ...submission});
"""
STATUS_NAME = 'getIncidentReviewerAssignmentStatusV1'
STATUS_ENTRY = ENTRY.replace(b'LOCAL TEN-ENDPOINT CANDIDATE', b'LOCAL ELEVEN-ENDPOINT CANDIDATE').replace(
    b'const base = require(\'./index\');',
    b"const base = require('./index');\nconst {createIncidentReviewerStatusCallableCandidate} = require('./linked-field/incident-reviewer-status-callable-candidate');"
).replace(b'module.exports = Object.freeze({...base, ...added, ...catalog, ...submission});',
          b'const status = createIncidentReviewerStatusCallableCandidate(options);\nmodule.exports = Object.freeze({...base, ...added, ...catalog, ...submission, ...status});')


def sha(body):
    return hashlib.sha256(body).hexdigest()


def read_source(name):
    if '\\' in name or ':' in name or posixpath.normpath(name) != name:
        raise ValueError('source path')
    file = ROOT / name
    if file.is_symlink() or file.is_junction() or not file.is_file() or not file.resolve().is_relative_to(ROOT):
        raise ValueError('source file')
    body = file.read_bytes()
    if len(body) > 262144:
        raise ValueError('source size')
    return body


def dependencies(body):
    text = body.decode('utf8')
    rows = list(REQUIRE.finditer(text))
    # Conservative inventory for this exact reviewed CJS corpus, not a general
    # JS parser or proof against arbitrary eval/obfuscated runtime code.
    if len(re.findall(r'\brequire\s*\(', text)) != len(rows):
        raise ValueError('computed require')
    return [row[2] for row in rows]


def resolve(owner, spec):
    if not spec.startswith('.') or '\\' in spec or ':' in spec:
        raise ValueError('local require')
    name = posixpath.normpath(posixpath.join(posixpath.dirname(owner), spec))
    if name == '..' or name.startswith('../') or name.startswith('/'):
        raise ValueError('escaping require')
    return name if posixpath.splitext(name)[1] else name + '.js'


def build_candidate(read=read_source, *, include_assignment_status=False):
    if type(include_assignment_status) is not bool:
        raise ValueError('candidate profile')
    manifest_body = read(MANIFEST)
    if sha(manifest_body) != MANIFEST_SHA:
        raise ValueError('baseline manifest')
    baseline = json.loads(manifest_body)
    files, origins, rewrites, source_hashes = {}, {}, [], {}
    for row in baseline['files']:
        source = row['path']
        if not source.startswith('functions-employee-link/') or source.rsplit('/', 1)[-1] in DEPENDENCY_PINS:
            continue
        body = read(source)
        if len(body) != row['bytes'] or sha(body) != row['sha256']:
            raise ValueError('frozen baseline changed')
        name = source.removeprefix('functions-employee-link/')
        files[name], origins[name] = body, source
        source_hashes[source] = sha(body)
    for name, pin in DEPENDENCY_PINS.items():
        source = 'functions-employee-link/' + name
        body = read(source)
        if sha(body) != pin:
            raise ValueError('dependency drift')
        files[name], origins[name] = body, source
        source_hashes[source] = sha(body)
    env = files['.env.pal-safety-hub-staging'].decode().replace('\r\n', '\n')
    if env != ('PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT=pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com\n'
               'PAL_EMPLOYEE_LINK_ACTIVATION_MODE=disabled\n'):
        raise ValueError('activation or identity drift')
    package = json.loads(files['package.json'])
    package['main'] = 'linked-field-candidate.js'
    files['package.json'] = (json.dumps(package, indent=2) + '\n').encode()
    # Only the in-memory derivative drops the inert submission registration.
    # Keep exactly ten registered/exported callables, rather than constructing
    # an unused eleventh handler then overwriting it. Frozen disk entry untouched.
    inert = b"exports.submitLinkedEmployeeFieldFormV2 = callable('submitLinkedEmployeeFieldFormV2');"
    if files['index.js'].count(inert) != 1:
        raise ValueError('submission registration boundary')
    replacement = b'// Submission registration is supplied by the candidate entry.'
    files['index.js'] = files['index.js'].replace(inert, replacement)
    rewrites.append({'source': 'functions-employee-link/index.js', 'from': inert.decode(), 'to': replacement.decode()})

    visited = set()

    def collect(source):
        if source in visited:
            return
        if not source.startswith('functions/') or posixpath.normpath(source) != source:
            raise ValueError('canonical dependency boundary')
        visited.add(source)
        if len(visited) > 50:
            raise ValueError('closure bound')
        body = read(source)
        source_hashes[source] = sha(body)
        name = 'linked-field/' + source.removeprefix('functions/')
        if name.rsplit('/', 1)[-1] in ('employee-link-policy.js', 'two-person-approval-policy.js'):
            if body != files[name.rsplit('/', 1)[-1]]:
                raise ValueError('policy version mismatch')
        if source.endswith('.js'):
            for spec in dependencies(body):
                if spec.startswith('../functions-employee-link/'):
                    target = spec.removeprefix('../functions-employee-link/') + '.js'
                    if target not in files:
                        raise ValueError('missing dedicated dependency')
                    rewrites.append({'source': source, 'from': spec, 'to': '../' + target.removesuffix('.js')})
                elif spec.startswith('.'):
                    collect(resolve(source, spec))
                elif spec not in EXTERNAL:
                    raise ValueError('unexpected external dependency')
            body = body.replace(b"'../functions-employee-link/", b"'../").replace(b'"../functions-employee-link/', b'"../')
        else:
            if not source.endswith('.json'):
                raise ValueError('dependency type')
            json.loads(body)
        files[name], origins[name] = body, source

    collect('functions/linked-field-callable-candidate.js')
    if include_assignment_status:
        collect('functions/incident-reviewer-status-callable-candidate.js')
    files['linked-field-candidate.js'] = STATUS_ENTRY if include_assignment_status else ENTRY
    origins['linked-field-candidate.js'] = 'generated-candidate-entry'
    for name, body in files.items():
        if name.endswith('.js'):
            for spec in dependencies(body):
                if spec.startswith('.'):
                    if resolve(name, spec) not in files:
                        raise ValueError('packaged dependency missing')
                elif spec not in EXTERNAL:
                    raise ValueError('packaged external dependency')
    record = {'scope': 'IN_MEMORY_UNDEPLOYED_CANDIDATE_NOT_SDK_DISCOVERY',
              'main': package['main'], 'callableNames': sorted(baseline['callableExports'] + NEW_NAMES + ([STATUS_NAME] if include_assignment_status else [])),
              'canonicalFiles': len(visited), 'requireRewrites': rewrites,
              'files': [{'path': name, 'bytes': len(body), 'sha256': sha(body), 'source': origins[name],
                         'sourceSha256': source_hashes.get(origins[name])}
                        for name, body in sorted(files.items())]}
    return files, record
