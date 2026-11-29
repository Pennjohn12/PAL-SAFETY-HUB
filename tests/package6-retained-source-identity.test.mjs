import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {verifyRetainedSourceIdentity,RETAINED_SOURCE_IDENTITY_PIN} from '../tools/package6-retained-source-identity.mjs';
const base=JSON.parse(fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-methods-sdk-r02/retained-source.json'));
function signed(m){const {manifestSha256,...body}=m;return{...body,manifestSha256:createHash('sha256').update(JSON.stringify(body)).digest('hex')};}
test('observed paired excluded-counter changes retain exact source identity and original observed full hashes',()=>{
  const a=verifyRetainedSourceIdentity(base),changed=structuredClone(base);changed.totals.entries-=11;changed.totals.skippedFiles-=11;
  const b=verifyRetainedSourceIdentity(signed(changed));assert.equal(a.identitySha256,RETAINED_SOURCE_IDENTITY_PIN);assert.equal(a.identitySha256,b.identitySha256);
  assert.notEqual(a.manifestSha256,b.manifestSha256);assert.equal(a.observedSkippedFiles,37);assert.equal(b.observedSkippedFiles,26);
  assert.equal(b.fullInstallationQualified,false);assert.equal(b.deferredResourcesQualified,false);
});
test('any selected source, alias, root, coverage, bound or unexplained entry drift remains rejected after self-hashing',()=>{
  for(const change of [m=>m.files[0].sha256='0'.repeat(64),m=>m.files[0].path+='-other',m=>m.links[0].target+='-other',m=>m.links.pop(),m=>m.root+='-other',m=>m.coverage.loadedGraph=true,m=>m.caps.totalBytes++,m=>m.totals.entries--,m=>m.totals.directories--,m=>m.totals.skippedDirectories--]){
    const m=structuredClone(base);change(m);assert.throws(()=>verifyRetainedSourceIdentity(signed(m)),e=>e.code==='IDENTITY_PIN');
  }
});
test('unrehashed changes, unknown fields, invalid counts and accessors deny without evaluating getters',()=>{
  const changed=structuredClone(base);changed.totals.entries--;changed.totals.skippedFiles--;assert.throws(()=>verifyRetainedSourceIdentity(changed),e=>e.code==='IDENTITY_INTEGRITY');
  for(const change of [m=>m.extra=true,m=>m.totals.entries=1.5,m=>m.totals.skippedFiles=-1,m=>m.totals.entries=0]){const m=structuredClone(base);change(m);assert.throws(()=>verifyRetainedSourceIdentity(m),e=>e.code==='IDENTITY_SHAPE');}
  for(const key of ['totals','manifestSha256']){const m=structuredClone(base);let touches=0;Object.defineProperty(m,key,{enumerable:true,get(){touches++;throw Error('PRIVATE');}});assert.throws(()=>verifyRetainedSourceIdentity(m),e=>e.code==='IDENTITY_SHAPE');assert.equal(touches,0);}
});
test('excluded-file exception is bounded0 through37; new growth cannot borrow the100000 traversal cap',()=>{
  const zero=structuredClone(base);zero.totals.entries-=37;zero.totals.skippedFiles=0;assert.equal(verifyRetainedSourceIdentity(signed(zero)).observedSkippedFiles,0);
  const over=structuredClone(base);over.totals.entries++;over.totals.skippedFiles++;assert.throws(()=>verifyRetainedSourceIdentity(signed(over)),e=>e.code==='IDENTITY_EXCLUDED_LIMIT');
  assert.equal(verifyRetainedSourceIdentity(base).excludedFileUpperBound,37);
});
