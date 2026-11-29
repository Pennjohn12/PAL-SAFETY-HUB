import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';
import {JOURNEY_LOCAL,prepareJourneyLocalGenerated,journeyFirestoreArguments,digest} from '../tools/package6-document-journey-runtime-local-scope.mjs';
test('direct generated assembly rewrites exact local helpers without SDK evaluation',()=>{
 const result=prepareJourneyLocalGenerated({startedAtMs:1000});assert.equal(result.manifest.generatedFiles.length,11);
 for(const row of result.manifest.generatedFiles){assert.equal(row.bytes,Buffer.byteLength(result.files[row.name]));assert.equal(row.sha256,digest(result.files[row.name]));}
 assert.ok(result.manifest.externalHelpers.includes(JOURNEY_LOCAL.repo+'/functions-public-intake/initial-scan-policy.js'));
 assert.equal(result.manifest.executionReady,false);assert.equal(result.manifest.nativeQualified,false);
 assert.ok(!Object.keys(result.files).includes('client-main.mjs'));
 assert.match(result.files[result.manifest.nativeClientEntry],/createDocumentJourneyOwnedRuntime/);
});
test('direct host retains approval and exact handshake gates before all native setup',()=>{
 const s=fs.readFileSync(new URL('../tools/package6-document-journey-runtime-local-host.mjs',import.meta.url),'utf8');
 assert.ok(s.indexOf("fail('APPROVAL')")<s.indexOf('plainFile(planPath)'));
 assert.ok(s.indexOf("fail('GO')")<s.indexOf('const prepared=prepareJourneyLocalGenerated'));
 assert.ok(s.indexOf("fail('GENERATED_PLAN_MISMATCH')")<s.indexOf('const target=C.root'));
 assert.doesNotMatch(s,/createServer\(|startClient|client-main\.mjs/);
 assert.match(s,/network\.diagnostic\(\)\.openSockets/);
 assert.match(s,/resultActorReadback=r\.result\.actorJournal/);
 assert.equal(JOURNEY_LOCAL.http,0);
});
test('direct host default invocation denies before source materialization or native setup',async()=>{
 const {main}=await import('../tools/package6-document-journey-runtime-local-host.mjs');
 await assert.rejects(main(),/P6_JOURNEY_HOST_APPROVAL/);
});
test('backend arguments have one project no imports and exact fixed ports/rules',()=>{
 const args=journeyFirestoreArguments({firestoreJar:JOURNEY_LOCAL.firestoreJar});assert.equal(args.filter(a=>a==='--project_id').length,1);
 assert.ok(!args.some(a=>/import|export/i.test(a)));assert.equal(args.at(-1),JOURNEY_LOCAL.root+'/candidate/firestore.p6.rules');
 assert.deepEqual(args.filter(a=>['8095','8096','9152'].includes(a)),['8095','8096','9152']);
});
