import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {buildFieldWorkflowHoldCandidates,HOLD_INPUTS,HELD_LEGACY_ROUTES,HOLD_STATEMENT} from '../tools/package8-field-workflow-hold-candidate.mjs';
import {buildLegacyIncidentCandidates,INPUTS,sha} from '../tools/package8-legacy-incident-candidate.mjs';
const read=name=>fs.readFileSync(new URL('../'+name,import.meta.url));
const held=buildFieldWorkflowHoldCandidates(),base=buildLegacyIncidentCandidates();
test('hold source changes only four legacy handler admissions two collection writes and report/JHA upload writes',()=>{
  new vm.Script(held.backend);
  for(const kind of ['backend','rules','storage']){
    let restored=held[kind];for(const patch of [...held.patches].reverse().filter(p=>p.kind===kind)){
      assert.equal(restored.split(patch.after).length,2);restored=restored.replace(patch.after,()=>patch.before);
    }
    assert.equal(restored,kind==='storage'?read('storage.rules').toString().replaceAll('\r\n','\n'):base[kind]);
    assert.equal(sha(held[kind]),held.hashes[kind]);
  }
  assert.equal(held.state,'IN_MEMORY_LEGACY_HOLD_SOURCE_ONLY_UNADOPTED');
});
test('generated held handler bodies reject before reading auth body or backend even for anonymous requests',async()=>{
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  for(const name of HELD_LEGACY_ROUTES){
    const start=held.backend.indexOf('exports.'+name+' ='),end=held.backend.indexOf('\nexports.',start+1);
    assert.ok(start>=0&&end>start);const c={exports:{},onCall:(_o,fn)=>fn,HttpsError};
    vm.runInNewContext(held.backend.slice(start,end),c,{timeout:1000});
    let reads=0;const request=new Proxy({},{get(){reads++;throw Error('PRIVATE');}});
    await assert.rejects(c.exports[name](request),e=>e.code==='failed-precondition'&&e.message==='Field submission is on hold. No automatic resend.');
    assert.equal(reads,0);assert.equal(typeof c.exports[name],'function');
    assert.equal(held.backend.slice(start).split(HOLD_STATEMENT)[0].includes('await'),false);
  }
});
test('held document rules deny writes without Office branch and preserve original read expressions',()=>{
  for(const [name,id] of [['fieldForms','formId'],['reports','reportId']]){
    const start=held.rules.indexOf('      match /'+name+'/{'+id+'} {'),end=held.rules.indexOf('\n      }',start),block=held.rules.slice(start,end);
    assert.match(block,/allow create: if false;/);assert.match(block,/allow update: if false;/);assert.match(block,/allow delete: if false;/);
    assert.ok(block.includes('allow read: if !linkedFieldServerRecord('+id+', resource.data)\n          && isProjectMemberById(projectId);'));
    assert.doesNotMatch(block,/isOffice/);
  }
});
test('held upload source preserves unrelated folders existing objects reads and delete denials',()=>{
  const a=held.storage.indexOf('    match /projects/{projectId}/{folder}/{fileName}'),b=held.storage.indexOf('\n    }',a),block=held.storage.slice(a,b);
  assert.ok(block.includes("'docs'"));assert.ok(block.includes("'photos'"));assert.doesNotMatch(block,/'dailyReports'|'jhaUploads'/);
  assert.ok(held.storage.includes('match /projects/{projectId}/dailyReports/{reportId}/{fileName} {\n      allow read: if isProjectMember(projectId);\n      allow write: if false;'));
  assert.equal((held.storage.match(/allow read:/g)||[]).length,(read('storage.rules').toString().match(/allow read:/g)||[]).length);
});
test('hold preparation refuses every stale helper rule or frozen source input without output adoption',()=>{
  for(const file of Object.keys({...HOLD_INPUTS,...INPUTS}))assert.throws(()=>buildFieldWorkflowHoldCandidates(name=>name===file?Buffer.concat([read(name),Buffer.from('\n')]):read(name)),/HOLD_SOURCE_HASH|CANDIDATE_SOURCE_HASH/);
  for(const file of ['firebase.json','firebase.staging.backend.json','functions/package.json'])assert.doesNotMatch(read(file).toString(),/field-workflow-hold-candidate/);
});
