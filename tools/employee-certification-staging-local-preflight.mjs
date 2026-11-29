// Offline evidence only. No SDK, browser, CLI, child process, project login,
// cloud probes, app imports, endpoint calls, filesystem writes or deployment.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const read = path => readFileSync(new URL(path, root), 'utf8');
const json = path => JSON.parse(read(path));
const sha = path => createHash('sha256').update(readFileSync(new URL(path, root))).digest('hex');
const target = 'pal-safety-hub-staging';
assert.equal(json('.firebaserc').projects.staging, target);
assert.notEqual(json('.firebaserc').projects.production, target);
const sources = [];
for (const config of ['firebase.json','firebase.staging.backend.json','firebase.public-intake.staging.json','firebase.employee-link.staging.json']) {
  const configured = json(config).functions;
  assert.ok(configured);
  for (const entry of Array.isArray(configured) ? configured : [configured]) {
    assert.match(entry.source,/^functions(?:-[a-z-]+)?$/);
    const base = entry.source + '/';
    const main = json(base+'package.json').main || 'index.js';
    assert.equal(main, 'index.js');
    const source = read(base+main);
    assert.doesNotMatch(source,/employee-certification-(?:host|upload)-candidate|employee-certification-staging-read-draft|employee-certification-full-staging-draft|employee-certification-staging-http|createEmployeeCertificationStagingHttp|createEmployeeCertificationFullStagingDraft|createEmployeeCertificationHost|createEmployeeCertificationUploadCandidate|createEmployeeCertificationStagingReadCandidate/);
    sources.push({config, source:entry.source, codebase:entry.codebase || 'default',
      configSha256:sha(config), mainSha256:sha(base+main)});
  }
}
assert.match(read('functions/index.js'), /certificationUpload: \{ available: false,/);
assert.match(read('projects.html'), /available: false \/\/ No verified employee upload transport/);
assert.match(read('functions-staging/index.js'), /exports\.stagingEnvironmentHealth\s*=/);
const historicalSource='PAL_CONTROL/PACKAGE_6_GAP1_SCANNER_SERVING_REVISION_OBSERVATION_2026_11_09_R01.json';
const historicalBindings='PAL_CONTROL/PACKAGE_6_GAP1_ENVIRONMENT_BINDINGS_OBSERVATION_2026_11_09_R01.json';
const worker=json(historicalSource), provider=json(historicalBindings);
assert.equal(worker.project,target);
assert.equal(provider.identity.project,target);
assert.equal(worker.service,'us-east1/pal-staging-malware-scanner');
const callback=provider.scannerCallback;
assert.equal(callback.region+'/'+callback.name,'us-central1/recordinitialscanresultv1');
assert.deepEqual(provider.buckets.map(bucket=>bucket.name).sort(), [
  'pal-safety-hub-staging-clamav-unscanned','pal-safety-hub-staging.firebasestorage.app'
]);

console.log(JSON.stringify({
  schema:1, target, verdict:'NOT_READY_UNKNOWN_DEPLOYED_EMPLOYEE_PREREQUISITES',
  checkedLocally:{sources, employeeCapability:false, stagingBootstrap:'health only (source)'},
  historicalIntakeLeadOnly:{scanner:worker.service, callback:callback.region+'/'+callback.name,
    buckets:provider.buckets.map(bucket=>bucket.name),
    evidence:[historicalSource,historicalBindings].map(file=>({file,sha256:sha(file)}))},
  notObserved:['dedicated deployed employee staging test host and service identity',
    'private create-only signer and exact-generation provider','employee report worker, current digest, matching callback audience and IAM',
    'pre-provisioned synthetic fixture isolation'],
  mayRunStaging:false, cloudReads:0, cloudWrites:0
},null,2));
