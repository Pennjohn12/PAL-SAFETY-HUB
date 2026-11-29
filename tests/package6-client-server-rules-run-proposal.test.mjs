// Preparation checks only: no network, package-manager, SDK or emulator invocation.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildSameVersionRunProposal,createSameVersionRulesFixture,PROPOSAL_PINS,SAME_VERSION,REPAIRED_LOCK} from '../tools/package6-client-server-rules-run-proposal.mjs';
import {unpackPinnedPnpm,candidateAdvisoryGraph} from '../tools/package6-client-server-rules-dependencies.mjs';
const sha=value=>createHash('sha256').update(value).digest('hex');
const read=name=>fs.readFileSync(new URL('../'+name,import.meta.url));

test('source-only proposal recovers the exact repaired graph without treating a missing old install as usable',()=>{
  const p=buildSameVersionRunProposal(),m=p.manifest;
  assert.equal(m.sourceVersion,SAME_VERSION);assert.equal(m.snapshot.outputs.length,57);
  assert.equal(Buffer.byteLength(p.dependencyFiles['pnpm-lock.yaml']),31895);
  assert.equal(sha(p.dependencyFiles['pnpm-lock.yaml']),REPAIRED_LOCK);
  assert.ok(!p.dependencyFiles['pnpm-lock.yaml'].includes('@grpc/grpc-js@1.9.16'));
  assert.equal(m.actionA.graph.packageVersions,88);
  for(const entry of m.dependencyPins){assert.equal(Buffer.byteLength(p.dependencyFiles[entry.path]),entry.bytes);assert.equal(sha(p.dependencyFiles[entry.path]),entry.sha256);}
  assert.equal(sha(JSON.stringify(m)),p.proposalSha256);
  assert.equal(m.approvalReady,false);assert.equal(m.executed,false);
  assert.ok(Object.values(m.permissions).every(value=>value===false));
  assert.ok(m.actionA.nativeArgv.includes('--frozen-lockfile'));
  assert.ok(m.actionA.nativeArgv.includes('--ignore-scripts'));
  assert.ok(!m.actionA.nativeArgv.includes('--no-frozen-lockfile'));
  assert.equal(m.actionA.bounds.automaticRetries,0);assert.equal(m.actionB.bounds.automaticRetries,0);
  assert.match(m.actionB.modes.server,/NOT server SDK or HTTP execution/);
  assert.match(m.actionB.modes.client,/not an actual signed-in browser/);
  assert.equal(fs.existsSync(m.actionA.root),false,'preparation must not create/install the SDK root');
  assert.equal(fs.existsSync(m.actionB.root),false,'preparation must not create/start a runtime root');
});

test('paired manifest bounds every synthetic slot, actor and expected Storage decision',()=>{
  const f=createSameVersionRulesFixture();
  assert.equal(f.firestore.seeded.length,22);assert.equal(f.firestore.attempts.length,5);
  assert.equal(f.firestore.paths.length,28);assert.equal(new Set(f.firestore.paths).size,28);
  assert.ok(!f.firestore.seeded.some(([p])=>p===f.firestore.missingProfile));
  for(const [,value] of [...f.firestore.seeded,...f.firestore.attempts])assert.equal(value.fixtureOwner,f.owner);
  assert.equal(f.actors.length,10);assert.ok(f.actors.filter(a=>a.uid).every(a=>a.claims.email.endsWith('@example.invalid')));
  assert.equal(f.storage.paths.length,12);assert.equal(new Set(f.storage.paths).size,12);
  assert.equal(f.storage.seeded.reduce((n,row)=>n+Buffer.byteLength(row.body),0),108);
  assert.ok(f.storage.seeded.every(row=>row.customMetadata.fixtureOwner===f.owner));
  assert.equal(f.storage.cases.length,368);
  assert.equal(new Set(f.storage.cases.map(row=>JSON.stringify(row))).size,368);
  for(const role of ['anonymous','outsider','disabled','unverified','missing-profile'])assert.ok(f.storage.cases.filter(row=>row.actor===role).every(row=>row.expected==='DENY'));
  for(const p of f.storage.paths.slice(8))assert.ok(f.storage.cases.filter(row=>row.path===p).every(row=>row.expected==='DENY'));
  assert.ok(f.storage.cases.filter(row=>row.operation==='delete'||row.contentType).every(row=>row.expected==='DENY'));
  for(const role of ['office','reviewer','admin'])for(const p of f.storage.paths.slice(0,8)){
    assert.equal(f.storage.cases.find(row=>row.actor===role&&row.path===p&&row.operation==='write'&&!row.contentType).expected,'ALLOW');
  }
  for(const role of ['employee','foreman'])for(const [index,p] of f.storage.paths.slice(0,8).entries()){
    assert.equal(f.storage.cases.find(row=>row.actor===role&&row.path===p&&row.operation==='read').expected,index<5?'ALLOW':'DENY');
  }
  assert.ok(Object.isFrozen(f.storage.cases));assert.ok(Object.isFrozen(f.firestore.seeded[0][1]));
});

test('cleanup and shutdown are exact approval boundaries, not broad clearing or process adoption',()=>{
  const p=buildSameVersionRunProposal(),b=p.manifest.actionB;
  assert.deepEqual(b.cleanup.firestorePaths,p.fixture.firestore.paths);assert.deepEqual(b.cleanup.storagePaths,p.fixture.storage.paths);
  assert.equal(b.cleanup.requiresExplicitApproval,true);
  assert.equal(b.exactFixture.firestoreSlots,28);assert.equal(b.exactFixture.storageObjects,12);
  assert.equal(b.host,'127.0.0.1');assert.ok(b.projectId.startsWith('demo-'));
  assert.equal(new Set(Object.values(b.proposedPorts)).size,4);
  assert.ok(b.processContract.some(text=>text.includes('changed input')));
  assert.ok(b.processContract.some(text=>text.includes('auxiliary listener')));
  assert.ok(b.cleanup.protocol.some(text=>text.includes('preserve it')));
  assert.ok(b.cleanup.protocol.some(text=>text.includes('Never clear')));
});

test('current pinned inputs and in-flight source changes fail closed instead of reviving historical approvals',()=>{
  for(const name of Object.keys(PROPOSAL_PINS))assert.throws(()=>buildSameVersionRunProposal(p=>p===name?Buffer.concat([read(p),Buffer.from(' ')]):read(p)),/SOURCE_DRIFT/);
  let count=0;assert.throws(()=>buildSameVersionRunProposal(name=>name==='tests/security-emulator/pnpm-lock.yaml'&&++count===2?Buffer.from('changed'):read(name)),/SOURCE_DRIFT/);
  const p=buildSameVersionRunProposal();assert.equal(p.manifest.sourcePins.find(row=>row.path==='functions-employee-link/pnpm-lock.yaml').sha256,'cbf1501b370898767dc0e7178d7f46f5ecb62a4be96d1dcd3679c1460ec0d7ef');
});

test('acquisition inputs verify all cached manager members and the exact advisory graph without extraction or requests',()=>{
  const archive=read('output/package8-private-toolchain-8f275be/pnpm-11.19.0.tgz'),manifest=read('output/package8-private-toolchain-8f275be/pnpm-files.json');
  const values=unpackPinnedPnpm(archive,manifest);
  assert.equal(Object.keys(values).length,891);assert.equal(values['bin/pnpm.mjs'].length,1464);
  assert.equal(sha(values['dist/pnpm.mjs']),'43695da62d5a62e0550977425ed39507f68d6f6c3390079ae8a33557f3dec989');
  assert.throws(()=>unpackPinnedPnpm(Buffer.concat([archive,Buffer.from('x')]),manifest),/DENIED/);
  assert.throws(()=>unpackPinnedPnpm(archive,Buffer.from('{}')),/DENIED/);
  const proposal=buildSameVersionRunProposal(),graph=candidateAdvisoryGraph(proposal.dependencyFiles['pnpm-lock.yaml']);
  assert.equal(Object.keys(graph).length,87);assert.equal(Object.values(graph).reduce((n,v)=>n+v.length,0),88);
  assert.deepEqual(graph['@grpc/grpc-js'],['1.14.5']);assert.throws(()=>candidateAdvisoryGraph(proposal.dependencyFiles['pnpm-lock.yaml']+'\n'),/DENIED/);
  const supervisor=read('tools/package6-client-server-rules-dependencies-run.ps1').toString();
  assert.ok(supervisor.includes('-ApprovedSameVersionDependencies'));assert.ok(supervisor.includes('$ExpectedSourceHash'));
  assert.ok(supervisor.includes("'--frozen-lockfile'"));assert.ok(supervisor.includes("'--ignore-scripts'"));
  assert.ok(!supervisor.includes('--no-frozen-lockfile'));assert.ok(!supervisor.includes('Remove-Item'));
  assert.ok(!supervisor.includes('emulators:'));assert.ok(!supervisor.includes('Invoke-WebRequest'));
  assert.ok(supervisor.indexOf("$stage='AUDIT'")<supervisor.indexOf("$stage='INSTALL'"));
});

test('one-attempt acquisition supervisor pins new sources and exposes only the separately requested prerequisite',()=>{
  const source=read('tools/package6-client-server-rules-dependencies-run.ps1').toString();
  for(const name of ['tools/package6-client-server-rules-run-proposal.mjs','tools/package6-client-server-rules-dependencies.mjs',
    'tools/package8-browser-sdk-advisory-check.mjs','tools/package8-browser-sdk-inventory.mjs']){
    const value=read(name);assert.ok(source.includes("'"+name.replaceAll('/','\\')+"') "+value.length+" '"+sha(value)+"'"));
  }
  assert.ok(!source.includes('_PIN_PENDING'));assert.ok(source.includes("$stage='PINS';Require-P6DependencyPins;Require-Absent $workspace"));
  assert.ok(source.includes("$info")===false,'environment isolation and bounded process implementation remain in the pinned existing helpers');
  assert.ok(source.includes("'PAL_P6_DEPENDENCY_WORKER_PID'=[string]$PID"));
  assert.ok(source.includes("'cli' 480000 2097152 $outerEnvironment"));
  assert.ok(source.includes("'--verify-installed') 60000"));
  assert.ok(source.includes("'one-attempt.lock'"));assert.ok(source.includes('[IO.FileMode]::CreateNew'));
});
