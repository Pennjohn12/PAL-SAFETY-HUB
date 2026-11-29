// Offline SOURCE/namespace compatibility, not Firebase rules enforcement.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildSensitiveSeparationCandidate} from '../tools/package6-sensitive-separation-candidate.mjs';
import {buildClientServerRulesCompatibility,ordinaryIntakeStorageFolders,COMPATIBILITY_INPUT_PINS} from '../tools/package6-client-server-rules-compatibility.mjs';
const root = new URL('../',import.meta.url), sha = value=>createHash('sha256').update(value).digest('hex');
const read = name=>fs.readFileSync(new URL(name,root));
const current = buildClientServerRulesCompatibility(), original = buildSensitiveSeparationCandidate();
// Reuse the established actual-page ordinary helper fixture without running
// its old tests. All ports remain synthetic; no browser/SDK or rules VM.
const fixtureFile = read('tests/package6-upload-bucket-ordinary-compatibility.test.mjs').toString('utf8');
const marker = 'const cases=[', until = fixtureFile.indexOf(marker);
assert.ok(until > 0 && fixtureFile.indexOf(marker,until+marker.length) === -1);
const prefix = fixtureFile.slice(0,until).replace("new URL('../projects.html',import.meta.url)",JSON.stringify(new URL('projects.html',root).href));
// fs.readFileSync requires a URL object for a file: URL string.
const fixtureModule = prefix.replace(JSON.stringify(new URL('projects.html',root).href),'new URL('+JSON.stringify(new URL('projects.html',root).href)+')')+'\nexport {fixture};';
const {fixture} = await import('data:text/javascript;base64,'+Buffer.from(fixtureModule).toString('base64'));

test('one exact source snapshot binds current client callers, 44-file server and candidate rules without deployment credit',()=>{
  const m=current.manifest;
  assert.equal(m.inputs.length,18);assert.equal(m.documentFileCount,44);assert.equal(m.callableBindings.length,8);
  assert.equal(sha(JSON.stringify({inputs:m.inputs,outputs:m.outputs})),m.versionSha256);
  for(const entry of m.outputs){assert.equal(Buffer.byteLength(current.files[entry.path]),entry.bytes);assert.equal(sha(current.files[entry.path]),entry.sha256);}
  for(const flag of ['sdkExecuted','rulesCompiled','rulesEnforced','browserExecuted','cloudObserved','deployed','executionReady','checklistComplete','configuredDocumentHost','fullClientDependencyClosureQualified'])assert.equal(m[flag],false);
  assert.equal(m.configuredRules.length,3);
  assert.ok(m.configuredRules.every(row=>!row.firestoreMatchesCandidate&&!row.storageMatchesCandidate));
  assert.equal(current.files['projects.html'],read('projects.html').toString('utf8'));
});

test('actual current office certification upload path is now present in the prepared namespace contract',async()=>{
  const f=fixture('uploadNewHireCertFiles');await f.run();
  const upload=f.events.find(row=>row.type==='upload'), url=f.events.find(row=>row.type==='url');
  assert.equal(upload.path.split('/')[2],'certs');assert.equal(url.path,upload.path);
  assert.equal(f.writes.length,1);assert.equal(f.writes[0].path,'newHireIntakes/synthetic-intake');
  assert.ok(f.writes[0].value.certFiles);assert.equal(f.audits.length,1);
  assert.deepEqual(ordinaryIntakeStorageFolders(current.storage),['certUploads','certs']);
  assert.ok(ordinaryIntakeStorageFolders(current.storage).includes(upload.path.split('/')[2]));
  assert.ok(original.storage.includes("allow write: if folder == 'certUploads' && isOffice()"),'historical source and its evidence are unchanged');
});

test('the two-clause fix preserves exact authorization, type-size, deletion and private denial source',()=>{
  const reversed=current.storage.replaceAll("folder in ['certUploads', 'certs']","folder == 'certUploads'");
  assert.equal(reversed,original.storage);assert.equal(current.rules,original.rules);
  assert.equal(current.storage.split("folder in ['certUploads', 'certs']").length,3);
  for(const name of ['payrollIdUploads','w4','ssn','identity','banking','payroll','certsExtra','CERTS','certs/extra'])
    assert.equal(current.manifest.ordinaryCertificationFolders.includes(name),false);
  assert.match(current.storage,/match \/quarantine\/newHireIntakes\/[\s\S]*?allow read, write, delete: if false;/);
  assert.match(current.storage,/match \/\{allPaths=\*\*\} \{\s*allow read, write: if false;/);
  for(const name of ['sensitivePayrollForms','sensitiveDailyAccessVaults','sensitiveIntakeVaults'])
    assert.match(current.rules,new RegExp('match /'+name+'/\\{[^}]+\\} \\{\\s*allow read, write, delete: if false;'));
  assert.ok(current.rules.includes('allow get, list: if isOffice() && !p6SensitiveFields(resource.data)'));
  assert.ok(current.rules.includes('!p6SensitiveFields(resource.data) && !p6SensitiveFields(request.resource.data)'));
});

test('existing ordinary project, photo and employee certificate helpers retain paths and no-success-on-denial behavior',async()=>{
  for(const [name,prefix] of [['handleDocUpload','projects/synthetic-project/docs/'],['handlePhotoUpload','projects/synthetic-project/photos/'],
    ['saveCertification','employees/synthetic-employee/certifications/'],['updateCertification','employees/synthetic-employee/certifications/']]){
    const f=fixture(name);await f.run();assert.ok(f.events.find(row=>row.type==='upload').path.startsWith(prefix));
    assert.equal(f.writes.length,1);assert.equal(f.audits.length,1);
  }
  for(const failAt of ['upload','url']){
    const f=fixture('uploadNewHireCertFiles',{failAt});await f.run();assert.equal(f.writes.length,0);assert.equal(f.audits.length,0);
    assert.equal(f.events.filter(row=>row.type==='upload').length,1);assert.equal(f.opened.length,0);
  }
  const signedOut=fixture('openNewHireStoredFile');signedOut.c.currentUser=null;
  await signedOut.c.openNewHireStoredFile(encodeURIComponent('newHireIntakes/synthetic-intake/certs/synthetic.pdf'));
  assert.equal(signedOut.events.length,0);
});

test('client, configuration and rules input drift is rejected rather than reusing a mismatched version',()=>{
  for(const target of ['projects.html','assets/js/config/pal-firebase.js','storage.rules','firebase.employee-link.rules.staging.json'])
    assert.throws(()=>buildClientServerRulesCompatibility(name=>name===target?Buffer.concat([read(name),Buffer.from('\n')]):read(name)),/SOURCE_DRIFT/);
  let count=0;
  assert.throws(()=>buildClientServerRulesCompatibility(name=>name==='projects.html'&&++count===2?Buffer.from('changed during collection'):read(name)),/SOURCE_DRIFT/);
  for(const [name,[bytes,pin]] of Object.entries(COMPATIBILITY_INPUT_PINS)){const value=read(name);assert.equal(value.length,bytes);assert.equal(sha(value),pin);}
});
