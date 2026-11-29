import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {lockedGraph} from '../tools/package8-browser-sdk-advisory-check.mjs';
import {validateCandidateGraph} from '../tools/package8-browser-probe-audit.mjs';
const baseline=lockedGraph(fs.readFileSync(new URL('./security-emulator/pnpm-lock.yaml',import.meta.url)));
const expected=()=>Object.fromEntries(Object.entries({...baseline,'@grpc/grpc-js':['1.14.5'],
  '@grpc/proto-loader':['0.7.15','0.8.1'],'@js-sdsl/ordered-map':['4.4.2']}).sort(([a],[b])=>a<b?-1:a>b?1:0));
test('full candidate graph is exactly87 package names/88 versions and retains all unrelated locked versions',()=>{
  const graph=expected();assert.equal(validateCandidateGraph(graph,baseline),graph);
  for(const [name,versions] of Object.entries(baseline))if(!['@grpc/grpc-js','@grpc/proto-loader'].includes(name))
    assert.deepEqual(graph[name],versions);
  for(const change of [g=>g.firebase=['12.0.0'],g=>g['@grpc/grpc-js']=['1.14.6'],g=>delete g['@js-sdsl/ordered-map'],
    g=>g.extra=['1.0.0'],g=>g['@grpc/proto-loader']=['0.8.1']]){
    const changed=expected();change(changed);assert.throws(()=>validateCandidateGraph(changed,baseline));
  }
});
test('isolated audit has no SDK/manager/install/adoption surface and stops before install on any advisory',()=>{
  const source=fs.readFileSync(new URL('../tools/package8-browser-probe-audit.mjs',import.meta.url),'utf8');
  assert.match(source,/--approved-isolated-candidate-audit/);assert.match(source,/if\(summary\.findings\.length\)process\.exitCode=2/);
  assert.match(source,/receipt\.candidateLockSha256/);
  assert.doesNotMatch(source,/import\(|require\(|spawn\(|writeFile|unlink|child_process|https?:\/\//);
});
