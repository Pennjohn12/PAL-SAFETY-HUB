import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildDocumentProviderR02} from '../tools/package6-document-provider-r02-source.mjs';
import {verifyRetainedSourceIdentity} from '../tools/package6-retained-source-identity.mjs';
const b=buildDocumentProviderR02(),sha=v=>createHash('sha256').update(v).digest('hex');
const current=JSON.parse(fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-delete-sdk-r02/retained-source.json'));
const line=b.child.match(/export const verifyProviderManifest=([^\n]+);/)[1];
const verify=Function('verifyRetainedSourceIdentity','RETAINED_IDENTITY_PIN','deny','return '+line)(verifyRetainedSourceIdentity,b.manifest.identityPin,()=>{throw Error('DENIED');});
test('fresh child composes the already-reviewed bounded source identity rather than stale whole-inventory cardinality',()=>{
  const result=verify(current);assert.equal(result.identitySha256,b.manifest.identityPin);
  assert.equal(result.fullInstallationQualified,false);assert.equal(result.observedSkippedFiles,25);
  const altered=structuredClone(current);altered.files[0].sha256='0'.repeat(64);
  const {manifestSha256,...body}=altered;altered.manifestSha256=sha(JSON.stringify(body));
  assert.throws(()=>verify(altered),e=>e.code==='IDENTITY_PIN');
  new vm.SourceTextModule(b.child); // Parse only. No linking or native SDK import.
});
test('all four identity denials have exact sanitized codes and private errors/accessors remain unreported',()=>{
  const start=b.child.indexOf('export function providerFailureOutput('),end=b.child.indexOf('\nif(process.argv[1]',start);
  const render=Function(b.child.slice(start,end).replace('export function','function')+';return providerFailureOutput;')();
  const rehash=m=>{const {manifestSha256,...body}=m;return {...body,manifestSha256:sha(JSON.stringify(body))};};
  const integrity=structuredClone(current);integrity.totals.entries--;
  const excluded=structuredClone(current);excluded.totals.entries+=13;excluded.totals.skippedFiles=38;
  const wrong=structuredClone(current);wrong.files[0].bytes++;
  for(const [input,code]of [[{},'IDENTITY_SHAPE'],[integrity,'IDENTITY_INTEGRITY'],[rehash(excluded),'IDENTITY_EXCLUDED_LIMIT'],[rehash(wrong),'IDENTITY_PIN']]){
    let error;try{verify(input);}catch(e){error=e;}
    assert.equal(error?.code,code);assert.equal(render('SOURCE',error),'P6_DOCUMENT_PROVIDER_FAIL|'+code);
  }
  for(const code of ['IDENTITY_SHAPE','IDENTITY_EXCLUDED_LIMIT','IDENTITY_INTEGRITY','IDENTITY_PIN'])assert.equal(render('SOURCE',{code,message:'PRIVATE'}),'P6_DOCUMENT_PROVIDER_FAIL|'+code);
  let reads=0;const error={message:'PRIVATE'};Object.defineProperty(error,'code',{get(){reads++;throw Error('PRIVATE');}});
  assert.equal(render('SOURCE',error),'P6_DOCUMENT_PROVIDER_FAIL|SOURCE');assert.equal(reads,0);
  assert.equal(render('SOURCE',{code:'OTHER_PRIVATE',message:'PRIVATE'}),'P6_DOCUMENT_PROVIDER_FAIL|SOURCE');
});
test('fresh paths plus exact child/proof/helper/self/tool gates retain disabled routes budgets and ownership proof',()=>{
  assert.match(b.runner,/ApprovedP6DocumentProviderSdkCheck.*ApprovedP6PowerShellCandidate/);
  assert.match(b.runner,/pal-p6-document-provider-sdk-r02/);assert.doesNotMatch(b.runner,/pal-p6-document-provider-sdk-r01/);
  assert.match(b.proof,/pal-p6-document-provider-sdk-r02/);assert.match(b.runner,/Require-Absent \$root/);
  for(const p of b.manifest.extraPins)assert.ok(b.runner.includes(p.sha256));
  assert.equal((b.runner.match(new RegExp(b.manifest.proofSha256,'g'))||[]).length,2);
  assert.ok(b.runner.includes(b.manifest.childSha256));assert.match(b.runner,/ROUTES_10\\\|DISABLED_10\\\|NO_RPC/);
  assert.ok(b.proof.includes("$limit=if($Phase -ceq 'SOURCE'){120000}else{30000}"));assert.equal((b.runner.match(/Require-OwnedFile \$hostFile 301360/g)||[]).length,2);
  assert.equal(b.manifest.executed,false);
});
test('changed retained checker or old reviewed inputs cannot generate a new candidate',()=>{
  for(const name of Object.keys(b.manifest.basePins))assert.throws(()=>buildDocumentProviderR02(n=>{const raw=fs.readFileSync(new URL('../tools/'+n,import.meta.url));return n===name?Buffer.concat([raw,Buffer.from('\n')]):raw;}),/P6_DOCUMENT_R02_SOURCE_DENIED/);
});
test('all materialized r02 sources match generator byte and hash pins without execution',()=>{
  for(const [key,suffix]of [['child','check.mjs'],['proof','proof.ps1'],['runner','run.ps1']]){
    const bytes=fs.readFileSync(new URL('../tools/package6-document-provider-r02-'+suffix,import.meta.url));
    assert.equal(bytes.length,b.manifest[key+'Bytes']);assert.equal(sha(bytes),b.manifest[key+'Sha256']);
  }
});
