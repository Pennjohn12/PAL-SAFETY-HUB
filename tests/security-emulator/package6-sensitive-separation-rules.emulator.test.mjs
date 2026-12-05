// UNRUN. One separately approved supervised local RULES-client execution only.
// This is not a replacement for the blocked native browser/UI fixture.
import test from 'node:test';
import {runSensitiveSeparationRulesMatrix,requireP6RulesScope} from './package6-sensitive-separation-rules-matrix.mjs';
import {verifyRetainedCandidate,composeBrowserSdkPort} from '../../tools/package8-browser-sdk-smoke.mjs';
requireP6RulesScope(process.env); // Before external resolution or evaluation.
test('sensitive payroll rules deny direct private access and preserve ordinary attendance',{timeout:90000},async()=>{
  await runSensitiveSeparationRulesMatrix({loadSdk:async()=>{
    requireP6RulesScope(process.env);const urls=verifyRetainedCandidate();
    const rules=await import(urls[0]);requireP6RulesScope(process.env);
    const client=await import(urls[1]);requireP6RulesScope(process.env);
    client.setLogLevel('silent');verifyRetainedCandidate();return composeBrowserSdkPort(rules,client);
  },emit:marker=>console.log(marker)});
});
