import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';
import {JOURNEY_LOCAL_R02 as C,prepareJourneyLocalGeneratedR02} from '../tools/package6-document-journey-runtime-local-scope-r02.mjs';
test('R02 graph uses corrected private controller/owner and all three fixed-root journals',()=>{const b=prepareJourneyLocalGeneratedR02({startedAtMs:1000});assert.equal(b.manifest.generatedFiles.length,16);
 for(const name of ['package6-document-flow-runtime-plan.mjs','package6-document-journey-actor-io.mjs','package6-document-journey-native-journal-io.mjs']){assert.ok(b.files[name].includes('pal-p6-document-journey-runtime-r02'));assert.ok(!b.files[name].includes('pal-p6-document-journey-runtime-r01'));}
 assert.match(b.files['journey-native-client.mjs'],/from '.\/package6-document-journey-native-owned.mjs'/);
 assert.match(b.files['package6-document-journey-native-owned.mjs'],/from '.\/package6-document-journey-native-controller.mjs'/);
 assert.match(b.files['package6-document-journey-native-direct-runner.mjs'],/reportPhase\('VALIDATING'\)/);
 assert.equal(C.hostMs,210000);assert.equal(C.supervisorMs,240000);assert.equal(C.http,0);assert.equal(b.manifest.executionReady,false);
});
test('R02 host defaults deny before any materialization/native operations',async()=>{const {main}=await import('../tools/package6-document-journey-runtime-local-host-r02.mjs');await assert.rejects(main(),/P6_JOURNEY_HOST_APPROVAL/);});
test('R02 attribution write uses exact owned root and unmeasured native file IO',()=>{const s=fs.readFileSync(new URL('../tools/package6-document-journey-runtime-local-host-r02.mjs',import.meta.url),'utf8');assert.match(s,/fs\.openSync\(C\.root\+'\/source-metrics.ndjson','wx',0o600\)/);assert.match(s,/io:metrics.io/);assert.match(s,/metrics\?\.close\(\)/);assert.match(s,/nowNs:process.hrtime.bigint/);assert.ok(!s.includes('hostMs:'));});
