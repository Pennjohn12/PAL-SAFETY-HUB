import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {buildDocumentJourneyNativeSupervisorR04Source,JOURNEY_R04_BUNDLE} from '../tools/package6-document-journey-native-supervisor-r04-source.mjs';
test('fresh current-bundle supervisor changes only named identifiers and preserves the complete consumed guard body',()=>{
  const prior=fs.readFileSync(new URL('../tools/package6-document-journey-runtime-local-run-r03.ps1',import.meta.url));
  const built=buildDocumentJourneyNativeSupervisorR04Source();
  const restored=built.source.replaceAll('pal-p6-document-journey-runtime-r04','pal-p6-document-journey-runtime-r03')
    .replaceAll('package6-document-journey-runtime-local-host-r04.mjs','package6-document-journey-runtime-local-host-r03.mjs')
    .replaceAll('package6-document-journey-runtime-local-scope-r04.mjs','package6-document-journey-runtime-local-scope-r03.mjs')
    .replaceAll('package6-document-journey-runtime-local-run-r04.ps1','package6-document-journey-runtime-local-run-r03.ps1')
    .replaceAll('document-journey-r04','document-journey-r03')
    .replaceAll('package6-document-journey-native-supervisor-r04-source.mjs','package6-document-journey-native-supervisor-r03-source.mjs')
    .replaceAll(JOURNEY_R04_BUNDLE,'f345046c620d2ccf1cfd090fde1d5edf4a2279ad4f34098ba267af0a970bc446');
  assert.equal(Buffer.from(restored).equals(prior),true,'old native process, scope, output and shutdown guards remain exact');
  assert.equal(built.manifest.hostMs,210000);assert.equal(built.manifest.supervisorMs,240000);
  assert.equal(built.manifest.executionReady,false);assert.equal(built.manifest.nativeQualified,false);
  assert.throws(()=>buildDocumentJourneyNativeSupervisorR04Source(()=>Buffer.concat([prior,Buffer.from('\n')])));
});
