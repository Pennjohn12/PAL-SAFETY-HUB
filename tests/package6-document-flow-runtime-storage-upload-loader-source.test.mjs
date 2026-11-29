// Storage-specific injected-memory collector/host integration. No native
// Module hook/cache or provider SDK is loaded/evaluated by these checks.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);
const hash=v=>createHash('sha256').update(v).digest('hex'),url=p=>pathToFileURL(path.join(root,p)).href;
const shared=fs.readFileSync(path.join(root,'tests/package6-document-flow-runtime-firestore-loader-source.test.mjs'),'utf8');
assert.equal(hash(shared),'bcef2403996658b5df2d7a07940918966cd2a8c222dd3852ed07c33bfb797211');
const end=shared.indexOf('// Reuse only the existing host model');assert.ok(end>0);
let source=shared.slice(0,end).replaceAll('Firestore','StorageUpload').replaceAll('FIRESTORE','STORAGE_UPLOAD').replaceAll('firestore','storage-upload')
  .replace('.pnpm/@google-cloud+storage-upload@9.3.1/node_modules/@google-cloud/storage-upload/build/src/',
    '.pnpm/@google-cloud+storage@8.4.0/node_modules/@google-cloud/storage/build/cjs/src/')
  .replace(':{name};',':{Upload:class MemoryUpload{},name};')
  .replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>"from '"+url('tools/'+name)+"'");
const {memoryLoader,absolute,canon}=await import('data:text/javascript;base64,'+Buffer.from(source+'\nexport {memoryLoader,absolute,canon};').toString('base64'));
const hostTest=fs.readFileSync(path.join(root,'tests/package6-document-flow-runtime-storage-upload-host-source.test.mjs'),'utf8');
assert.equal(hash(hostTest),'378b4a4e5585b5db615c7cf4226a4d9ce7c84f2a6ce814eabb74232ace135acb');
const hostEnd=hostTest.indexOf("test('collected constructor");assert.ok(hostEnd>0);
const hostModel=hostTest.slice(0,hostEnd).replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>"from '"+url('tools/'+name)+"'");
const {capturedFixture,attachMetadataCopy,journey,attachHost,finish}=await import('data:text/javascript;base64,'+Buffer.from(hostModel+'\nexport {capturedFixture,attachMetadataCopy,journey,attachHost,finish};').toString('base64'));

test('Storage specialization preserves reviewed guard/cache/allocation mechanics without changing Firestore r02',()=>{
  const original=fs.readFileSync(path.join(root,'tools/package6-document-flow-runtime-firestore-loader-source.mjs'),'utf8');
  assert.equal(hash(original),'6904902c357d23a65cda33939f22e9173b862d6c30875eac8087ff54e38bd82a');
  let expected=original.replaceAll('Firestore','StorageUpload').replaceAll('FIRESTORE','STORAGE_UPLOAD').replaceAll('firestore','storage-upload')
    .replace('.pnpm/@google-cloud+storage-upload@9.3.1/node_modules/@google-cloud/storage-upload/build/src/',
      '.pnpm/@google-cloud+storage@8.4.0/node_modules/@google-cloud/storage/build/cjs/src/')
    .replace('prepareHost({db,qualificationMaxAttempts})','prepareHost(options)')
    .replace('prepareDocumentFlowStorageUploadHost({db,modules,qualificationMaxAttempts})','prepareDocumentFlowStorageUploadHost({...options,modules})');
  let actual=fs.readFileSync(path.join(root,'tools/package6-document-flow-runtime-storage-upload-loader-source.mjs'),'utf8');
  const addition=`          // Bind class/method identities at collection, BEFORE handing exports
          // to a caller. Capturing them only during later host preparation would
          // accept a class changed between those phases. No getters are called.
          const ctor=callable(own(value,'Upload')),proto=object(own(ctor,'prototype'));
          for(let target of [ctor,proto])for(let n=0;target&&target!==Object.prototype&&target!==Function.prototype;n++){
            if(n>=8)fail('EXPORT_PROTOTYPE_DEPTH');object(target);exportsState.set(target,snapshot(target));target=Object.getPrototypeOf(target);
          }
`;
  actual=actual.replaceAll('\r\n','\n');expected=expected.replaceAll('\r\n','\n');
  assert.equal(actual.split(addition).length,2);actual=actual.replace(addition,'');
  assert.equal(actual.slice(actual.indexOf('// INACTIVE source composition.')).trim(),expected.trim());
  const r02=fs.readFileSync(path.join(root,'tools/package6-document-firestore-host-r02-run.ps1'));
  assert.equal(hash(r02),'0a145e46d5f89d96136f1b2cab5ae73aa899e2dc28e24bb73a457111f7742dbc');
});

test('one observed retained Upload export constructs the same full-journey writer host and restores owned hooks',async()=>{
  let captured;const x=await capturedFixture();attachMetadataCopy(x);
  attachHost(x,{hostFor(modules,args){
    captured=memoryLoader(modules);const loaded=captured.loader.collect();assert.equal(loaded['resumable-upload.js'],modules['resumable-upload.js']);
    return captured.loader.prepareHost(args);
  }});
  const approval=await journey(x);await x.ledger.validate();
  assert.equal(x.records.get('sensitiveDownloadApprovals/'+approval.approvalId).state,'consumed');
  assert.equal(x.ledger.diagnostic().applicationWrites,31);assert.equal(x.lines.length,41);assert.equal(x.f.counts().puts,1);
  assert.equal(captured.loader.diagnostic().requiredExports,1);assert.equal(captured.counters.constructed,1);
  assert.equal(captured.loader.assertCurrent(),true);finish(x);captured.loader.close();
  const d=captured.loader.diagnostic();assert.equal(d.phase,'CLOSED');assert.equal(d.restoredHookCount,4);
  assert.equal(d.nativeQualified,false);assert.equal(d.executionReady,false);assert.equal(d.ownershipCredit,false);assert.equal(d.cleanupReady,false);
  assert.equal(Object.keys(captured.ModelModule._cache).length,1,'no cache evidence eviction');
});

test('Storage source/alias/cache substitution and foreign exports deny before host publication',()=>{
  for(const mode of ['bytes','alias','cache','return']){
    const x=memoryLoader({},mode==='return'?{returned(){return {};}}:{});
    if(mode==='bytes')x.bytes.set(canon(absolute('resumable-upload.js')),Buffer.from('foreign'));
    if(mode==='alias'){const [key]=x.alias.keys();x.alias.set(key,'C:/foreign');}
    if(mode==='cache'){const f=absolute('resumable-upload.js');x.ModelModule._cache[f]=new x.ModelModule(f);}
    assert.throws(()=>x.loader.collect());assert.equal(x.loader.diagnostic().hostPrepared,false);
  }
});

test('post-collection export drift and foreign hook replacement fail without overwriting foreign state',()=>{
  const identity=memoryLoader();const exports=identity.loader.collect();
  exports['resumable-upload.js'].Upload.prototype.unapproved=true;
  assert.throws(()=>identity.loader.assertCurrent());assert.throws(()=>identity.loader.prepareHost({}));
  assert.equal(identity.loader.diagnostic().hostPrepared,false);assert.throws(()=>identity.loader.close());
  const x=memoryLoader();x.loader.collect();x.ModelModule._cache[absolute('resumable-upload.js')].exports.injected=true;
  assert.throws(()=>x.loader.assertCurrent());assert.throws(()=>x.loader.close());assert.equal(x.loader.diagnostic().restoredHookCount,4);
  const y=memoryLoader();y.loader.collect();const foreign=()=>{};
  Object.defineProperty(y.ModelModule,'_load',{value:foreign,configurable:true});
  assert.throws(()=>y.loader.close());assert.equal(y.ModelModule._load,foreign);assert.equal(y.loader.diagnostic().restoredHookCount,3);
});

