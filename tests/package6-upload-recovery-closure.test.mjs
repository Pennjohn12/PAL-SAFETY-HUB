import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildUploadRecoveryClosure,buildUploadRecoveryFactoryClosure,inspectUploadRecoveryFactoryClosure} from '../tools/package6-upload-recovery-closure.mjs';
import {buildUploadScanQueueSource} from '../tools/package6-upload-scan-queue-source.mjs';

const mutatedFactory=change=>{
  const original=buildUploadScanQueueSource(),bundle={files:{...original.files},manifest:{...original.manifest,files:original.manifest.files.map(row=>({...row}))}};
  change(bundle);
  // Test-only hashes do not establish source provenance or runtime permission.
  bundle.manifest.files=Object.entries(bundle.files).map(([path,source])=>({path,bytes:Buffer.byteLength(source),sha256:createHash('sha256').update(source).digest('hex')}));
  return bundle;
};

test('inactive upload factory closes all six reviewed local files without native dependencies or service entry',()=>{
  const result=buildUploadRecoveryFactoryClosure();assert.equal(result.manifest.files.length,6);
  assert.equal(result.manifest.entryInitializesSdk,false);assert.equal(result.manifest.executionReady,false);assert.equal(result.manifest.nativeDependencyQualified,false);
  assert.deepEqual(result.manifest.externalSpecifiers,[]);assert.ok(result.manifest.builtinSpecifiers.includes('node:crypto'));
  for(const edge of result.manifest.edges)assert.ok(Object.hasOwn(result.files,edge.to));
  assert.equal(result.files['functions-public-intake/index.js'],undefined);assert.equal(result.files['package.json'],undefined);
  assert.equal(result.manifest.bundleSha256,createHash('sha256').update(JSON.stringify(result.files)).digest('hex'));
});

test('factory closure rejects unresolved external dynamic escaping and orphan source instead of inventing an SDK host',()=>{
  for(const appended of ["\nrequire('firebase-admin');","\nrequire('./missing');","\nrequire('../other');","\nrequire(variable);","\nimport('firebase-admin');"]){
    const bundle=mutatedFactory(b=>b.files[b.manifest.entry]+=appended);assert.throws(()=>inspectUploadRecoveryFactoryClosure(bundle));
  }
  const missing=mutatedFactory(b=>delete b.files['functions-public-intake/initial-scan-policy.js']);assert.throws(()=>inspectUploadRecoveryFactoryClosure(missing));
  const orphan=mutatedFactory(b=>b.files['functions-public-intake/extra.js']='module.exports={};');assert.throws(()=>inspectUploadRecoveryFactoryClosure(orphan));
});

test('factory closure binds source manifest and never evaluates even an inert throwing test marker',()=>{
  const drift=mutatedFactory(()=>{});drift.files[drift.manifest.entry]+='\n// changed';assert.throws(()=>inspectUploadRecoveryFactoryClosure(drift));
  const duplicate=mutatedFactory(()=>{});duplicate.manifest.files[0]=duplicate.manifest.files[1];assert.throws(()=>inspectUploadRecoveryFactoryClosure(duplicate));
  const sourceOnly=mutatedFactory(b=>b.files[b.manifest.entry]+="\nthrow Error('MUST_NOT_EVALUATE');");
  assert.doesNotThrow(()=>inspectUploadRecoveryFactoryClosure(sourceOnly)); // parse-only, NOT approval/provenance
});
test('complete parse-only closure preserves cross-folder policy layout and inventories external dependency inputs',()=>{
  const c=buildUploadRecoveryClosure();
  for(const name of ['functions-public-intake/public-upload-receipt-candidate.js','functions-public-intake/sensitive-vault-actor-candidate.js','functions/linked-field-session-service.js','functions-employee-link/privileged-auth-policy.js'])assert.ok(c.files[name],name);
  assert.equal(c.manifest.dependencyInputs.length,2);assert.ok(c.manifest.externalSpecifiers.includes('firebase-admin'));
  for(const row of c.manifest.files)assert.equal(createHash('sha256').update(c.files[row.path]).digest('hex'),row.sha256);
  assert.match(c.manifest.state,/NOT_DEPENDENCY_SDK_OR_RUNTIME_QUALIFIED/);
});
test('prepared entry cannot accidentally package the known unsafe retention deletion branch or alter frozen entry',()=>{
  const c=buildUploadRecoveryClosure();assert.doesNotMatch(c.files['functions-public-intake/sensitive-vault-retention.js'],/bucket\.file\(|transaction\.update\(/);
  assert.match(c.files['functions-public-intake/index.js'],/finalizationReceipt/);
  assert.equal(createHash('sha256').update(fs.readFileSync(new URL('../functions-public-intake/index.js',import.meta.url))).digest('hex'),'21609f2fae290203538d3bb5d54a7b3020f2129463d6236a2327f463d3016536');
});

test('source-only root package selects preserved sibling entry without adopting or upgrading its dependencies',()=>{
  const c=buildUploadRecoveryClosure(),root=JSON.parse(c.files['package.json']),original=JSON.parse(fs.readFileSync(new URL('../functions-public-intake/package.json',import.meta.url),'utf8'));
  assert.equal(root.main,'functions-public-intake/index.js');assert.ok(c.files[root.main]);assert.equal(original.main,'index.js');
  assert.deepEqual(root.dependencies,original.dependencies);assert.deepEqual(root.overrides,original.overrides);assert.deepEqual(root.engines,original.engines);
  assert.equal(c.manifest.runtimeLayout.entryInitializesSdk,true);assert.equal(c.manifest.runtimeLayout.executionReady,false);
  assert.equal(c.files['pnpm-lock.yaml'],undefined); // not silently adopting the inventoried lock
});
