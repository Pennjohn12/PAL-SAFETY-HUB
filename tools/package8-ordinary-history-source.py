"""Closed in-memory 13-route candidate; no SDK, archive writes or adoption."""
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE_SHA = '566770c67a0096e4845bf98483b4c0e1885124aed5fbb7dc7c23360c6333445b'
BASE_MANIFEST = 'b199d27fb414788dd217c415e6ecd22c28a47880f4a26091410129aeb5f9c754'
PINS = {
    'functions/ordinary-field-history.js': '2c6b14e0fe35331109dca42596a1831006285ac00549df21ce037512936e17e7',
    'functions/ordinary-field-history-callable-candidate.js': 'f96a53143357b5c11a9f024ad020c9ce0ebf24e52c3bc4991343e925dd85ef45',
    'assets/js/legacy-field-form-boundary.js': '74144bc8db04a3a5f586f48a934b6abd88ec818ddabb4f32d7e7a45c7eb3839b',
}
sha = lambda body: hashlib.sha256(body).hexdigest()

def replace_once(body, before, after):
    if body.count(before) != 1:
        raise ValueError('ordinary candidate boundary')
    return body.replace(before, after)

def build_ordinary_candidate():
    base_path = ROOT / 'tools/package8-linked-field-candidate-source.py'
    if base_path.is_symlink() or not base_path.is_file() or sha(base_path.read_bytes()) != BASE_SHA:
        raise ValueError('frozen builder drift')
    spec = importlib.util.spec_from_file_location('pal_frozen_source_builder', base_path)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    manifest = base.read_source('PAL_CONTROL/PACKAGE_8_10_REVIEWER_STATUS_SOURCE_MANIFEST.json')
    if sha(manifest) != BASE_MANIFEST:
        raise ValueError('frozen source manifest drift')
    files, record = base.build_candidate(include_assignment_status=True)
    if record != json.loads(manifest):
        raise ValueError('frozen eleven-route profile drift')
    sources = {name: base.read_source(name) for name in PINS}
    if any(sha(body) != PINS[name] for name, body in sources.items()):
        raise ValueError('ordinary source drift')
    additions = []
    for source in list(PINS)[:2]:
        body = sources[source]
        for old in ['../functions-employee-link/activation-mode', '../functions-employee-link/callable-error']:
            if old.encode() in body:
                new = '../' + old.rsplit('/', 1)[1]
                body = body.replace(old.encode(), new.encode())
                record['requireRewrites'].append({'source': source, 'from': old, 'to': new})
        name = 'linked-field/' + source.removeprefix('functions/')
        files[name] = body
        additions.append({'path': name, 'bytes': len(body), 'sha256': sha(body), 'source': source, 'sourceSha256': PINS[source]})
    policy = sources['assets/js/legacy-field-form-boundary.js'].replace(b'\r\n', b'\n')
    policy = replace_once(policy, b'export const LEGACY_INCIDENT_UNAVAILABLE', b'const LEGACY_INCIDENT_UNAVAILABLE')
    policy = replace_once(policy, b'export function canUseLegacyFieldForm', b'function canUseLegacyFieldForm')
    policy = b"'use strict';\n" + policy + b'\nmodule.exports=Object.freeze({canUseLegacyFieldForm});\n'
    files['linked-field/legacy-field-form-boundary.js'] = policy
    additions.append({'path': 'linked-field/legacy-field-form-boundary.js', 'bytes': len(policy), 'sha256': sha(policy),
                      'source': 'assets/js/legacy-field-form-boundary.js', 'sourceSha256': PINS['assets/js/legacy-field-form-boundary.js']})
    entry = files['linked-field-candidate.js']
    entry = replace_once(entry, b'LOCAL ELEVEN-ENDPOINT CANDIDATE', b'LOCAL THIRTEEN-ENDPOINT CANDIDATE')
    entry = replace_once(entry, b'const {defineString} =', b'const {defineString,defineSecret} =')
    old = b'module.exports = Object.freeze({...base, ...added, ...catalog, ...submission, ...status});'
    new = b"""const {createOrdinaryFieldHistoryCallableCandidate}=require('./linked-field/ordinary-field-history-callable-candidate');
const ordinaryCursorSecret=defineSecret('PAL_ORDINARY_HISTORY_CURSOR_KEY');
const ordinary=createOrdinaryFieldHistoryCallableCandidate({onCall,HttpsError,db:options.db,authApi:options.authApi,
  now:options.now,readActivationMode:options.readActivationMode,readProjectId:()=>process.env.GCLOUD_PROJECT,
  readCursorKey:()=>{const value=ordinaryCursorSecret.value();
    if(typeof value!=='string'||value.length!==64||!/^[0-9a-f]{64}$/.test(value))throw Error('ORDINARY_HISTORY_KEY_UNAVAILABLE');
    return Buffer.from(value,'hex');},serviceAccount:options.serviceAccount,cursorSecret:ordinaryCursorSecret});
module.exports = Object.freeze({...base, ...added, ...catalog, ...submission, ...status, ...ordinary});"""
    files['linked-field-candidate.js'] = replace_once(entry, old, new)
    for name, body in files.items():
        if name.endswith('.js'):
            for dependency in base.dependencies(body):
                if dependency.startswith('.'):
                    if base.resolve(name, dependency) not in files:
                        raise ValueError('ordinary packaged dependency missing')
                elif dependency not in base.EXTERNAL:
                    raise ValueError('ordinary external dependency')
    for row in record['files']:
        if row['path'] == 'linked-field-candidate.js':
            row.update(bytes=len(files[row['path']]), sha256=sha(files[row['path']]))
    record['files'] = sorted(record['files'] + additions, key=lambda row: row['path'])
    record['canonicalFiles'] += 3
    record['callableNames'] = sorted(record['callableNames'] + ['listOrdinaryFieldHistoryV1', 'getOrdinaryFieldRecordV1'])
    if len(files) != 50 or len(record['callableNames']) != 13 or len(set(record['callableNames'])) != 13:
        raise ValueError('ordinary profile count')
    return files, record
