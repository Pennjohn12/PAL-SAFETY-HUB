import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import {createHash} from 'node:crypto';
import {JOURNEY_LOCAL_R03 as C,prepareJourneyLocalGeneratedR03} from '../tools/package6-document-journey-runtime-local-scope-r03.mjs';
const sha=s=>createHash('sha256').update(s).digest('hex');
test('R03 host is exact R02 orchestration with attempt identities changed only',()=>{
 const old=fs.readFileSync(new URL('../tools/package6-document-journey-runtime-local-host-r02.mjs',import.meta.url));assert.equal(sha(old),'af4579419f2888e4a0a22f7850a6c1d316f16cbff5e3b13bf9b0b2db37cce81c');
 assert.equal(sha(fs.readFileSync(new URL('../tools/package6-document-journey-runtime-local-scope-r02.mjs',import.meta.url))),'858607fa71bf6268db515b098ab267379b5a24f7acd991ddbf328bd4b8005df2');
 const fresh=fs.readFileSync(new URL('../tools/package6-document-journey-runtime-local-host-r03.mjs',import.meta.url),'utf8');
 const reversed=fresh.replaceAll('JOURNEY_LOCAL_R03','JOURNEY_LOCAL_R02').replaceAll('requireJourneyLocalPlanR03','requireJourneyLocalPlanR02').replaceAll('journeyFirestoreArgumentsR03','journeyFirestoreArgumentsR02').replaceAll('prepareJourneyLocalGeneratedR03','prepareJourneyLocalGeneratedR02').replaceAll('runtime-local-scope-r03.mjs','runtime-local-scope-r02.mjs');
 assert.equal(reversed,old.toString());
});
test('R03 actual generated graph binds both exact BigInt adapters and all journal paths to fresh root',()=>{
 const b=prepareJourneyLocalGeneratedR03({startedAtMs:1000});assert.equal(b.manifest.generatedFiles.length,16);assert.equal(b.manifest.bigintIo.root,C.root);
 for(const name of ['package6-document-flow-runtime-plan.mjs','package6-document-journey-actor-io.mjs','package6-document-journey-native-journal-io.mjs']){assert.ok(b.files[name].includes('pal-p6-document-journey-runtime-r03'));assert.ok(!/pal-p6-document-journey-runtime-r0[12]/.test(b.files[name]));}
 for(const name of ['package6-document-journey-actor-io.mjs','package6-document-journey-native-journal-io.mjs']){assert.match(b.files[name],/statOptions=Object.freeze\(\{bigint:true\}\)/);assert.ok(!/Number\(dev\)|Number\(ino\)/.test(b.files[name]));assert.match(b.files[name],/size:Number\(size\)/);}
 for(const row of b.manifest.generatedFiles){assert.equal(row.sha256,sha(b.files[row.name]));assert.equal(row.bytes,Buffer.byteLength(b.files[row.name]));}
 assert.equal(C.hostMs,210000);assert.equal(C.supervisorMs,240000);assert.equal(C.http,0);assert.equal(b.manifest.executionReady,false);
});
test('R03 host default invocation denies before any native setup or root creation',async()=>{const before=fs.existsSync(C.root),{main}=await import('../tools/package6-document-journey-runtime-local-host-r03.mjs');await assert.rejects(main(),/P6_JOURNEY_HOST_APPROVAL/);assert.equal(fs.existsSync(C.root),before);});
