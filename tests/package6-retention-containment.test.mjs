import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {createRequire} from 'node:module';
import {buildRetentionContainmentCandidate} from '../tools/package6-retention-containment-candidate.mjs';
const require=createRequire(import.meta.url);
function fixture({held=false,lateHold=false,state='clean'}={}){
  const record={path:'synthetic/identity.pdf',type:'Social Security Card',retentionPolicyVersion:2,
    malwareScanStatus:state,identityVerifiedAt:'2026-01-01T00:00:00Z',manualReviewStartedAt:'2026-01-01T00:00:00Z',legalHold:held};
  let deletes=0,writes=0,audits=0;const module={exports:{}};
  vm.runInNewContext(buildRetentionContainmentCandidate().source,{module,exports:module.exports,
    require:spec=>{if(spec==='crypto')return require('node:crypto');if(spec==='./sensitive-vault-policy'){
      const policy=require('../functions-public-intake/sensitive-vault-policy');
      return {...policy,retentionDecision:(...args)=>{const decision=policy.retentionDecision(...args);if(lateHold)record.hrHold=true;return decision;}};
    }throw Error('unexpected import');}});
  const db={collection:name=>({limit:()=>({get:async()=>{
    if(name==='sensitiveIntakeVaults')return {docs:[{id:'synthetic',data:()=>({payrollIdFiles:[record]})}]};
    if(name==='users')return {docs:[]};throw Error('unexpected collection');
  }})}),runTransaction:()=>{writes++;throw Error('forbidden transaction');}};
  return {record,run:()=>module.exports.enforceSensitiveVaultRetention({mode:'enforce',db,
    bucket:{file:()=>{deletes++;throw Error('forbidden Storage');}},FieldValue:{serverTimestamp:()=>{writes++;}},
    writeAudit:async()=>{audits++;},now:Date.parse('2026-11-02T00:00:00Z')}),counts:()=>({deletes,writes,audits})};
}
test('eligible clean and nonclean objects are deferred without delete authority or metadata mutation',async()=>{
  for(const state of ['clean','infected','timeout','manual-review']){const f=fixture({state});const r=await f.run();assert.equal(r.deleted,0);assert.equal(r.deferred,1);assert.deepEqual(f.counts(),{deletes:0,writes:0,audits:0});assert.equal(f.record.retentionState,undefined);}
});
test('existing and newly visible holds remain retained without destructive calls',async()=>{
  for(const options of [{held:true},{lateHold:true}]){const f=fixture(options),r=await f.run();assert.equal(r.held,options.held?1:0);assert.equal(r.deferred,options.lateHold?1:0);assert.deepEqual(f.counts(),{deletes:0,writes:0,audits:0});}
});
test('source containment refuses drift and explicitly does not claim a working hold/delete coordinator',()=>{
  assert.throws(()=>buildRetentionContainmentCandidate(()=>Buffer.from('changed')),/SOURCE_DRIFT/);
  assert.equal(buildRetentionContainmentCandidate().blocker,'SHARED_TRUSTED_HOLD_AND_DELETE_COORDINATION_NOT_IMPLEMENTED');
});
