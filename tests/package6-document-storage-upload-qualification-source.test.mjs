// Offline injected-memory qualifier and in-memory source composition only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {qualifyDocumentStorageUploadBindings} from '../tools/package6-document-flow-runtime-storage-upload-qualification-source.mjs';
import {buildDocumentStorageUploadQualificationSource,DOCUMENT_STORAGE_UPLOAD_QUALIFICATION_PINS} from '../tools/package6-document-storage-upload-host-source.mjs';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);
const hash=v=>createHash('sha256').update(v).digest('hex'),url=p=>pathToFileURL(path.join(root,p)).href;
function prefix(file,pin,marker,extra){
  let s=fs.readFileSync(path.join(root,file),'utf8');assert.equal(hash(s),pin);const end=s.indexOf(marker);assert.ok(end>0);
  s=s.slice(0,end).replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>"from '"+url('tools/'+name)+"'");
  return 'data:text/javascript;base64,'+Buffer.from(s+'\nexport {'+extra+'};').toString('base64');
}
const {memoryLoader}=await import(prefix('tests/package6-document-flow-runtime-storage-upload-loader-source.test.mjs','3f58da5d06c6fff1848b9ec8a0692a1e0d7b0b7ab9dd03aa9ef3369d64f5907c',"test('Storage specialization",'memoryLoader'));
const {model}=await import(prefix('tests/package6-document-flow-runtime-storage-upload-host-source.test.mjs','378b4a4e5585b5db615c7cf4226a4d9ce7c84f2a6ce814eabb74232ace135acb',"test('collected constructor",'model'));
function fixture(change=()=>{}){const capture={},m=model(capture);change(m.Upload);const x=memoryLoader({'resumable-upload.js':{Upload:m.Upload}},{activate:false});return {...x,capture};}

test('Upload-only qualifier drives one public writer and closes local guards with memory auth/response only',async()=>{
  const x=fixture(),result=await qualifyDocumentStorageUploadBindings({loader:x.loader});
  assert.equal(result.uploads,1);assert.equal(result.memoryReadBytes,9);assert.equal(result.injectedRequests,1);assert.equal(result.injectedResponses,1);
  assert.equal(result.syntheticPrecursorWrites,2);assert.equal(result.memoryJournalRows,7);assert.equal(result.realBackendCalls,0);
  assert.equal(x.capture.upload.closed,true);assert.equal(x.capture.upload.writableFinished,true);
  assert.equal(x.loader.diagnostic().phase,'CLOSED');assert.equal(x.loader.diagnostic().restoredHookCount,4);
  for(const k of ['nativeQualified','executionReady','ownershipCredit','cleanupReady','googleAuthQualified','gaxiosQualified','nodeFetchResponseQualified','httpQualified','journeyQualified','durabilityQualified'])assert.equal(result[k],false);
  assert.equal(JSON.stringify(result).includes('https://'),false);
});

test('constructor and writer failures never produce qualification success or hide closure failure',async()=>{
  const x=fixture(U=>{Object.defineProperty(U.prototype,'_destroy',{value(){},configurable:true});});
  await assert.rejects(qualifyDocumentStorageUploadBindings({loader:x.loader}),/PRIMARY_HOST/);
  const y=fixture(U=>{U.prototype.startUploading=async function(){throw Error('private synthetic fault');};});
  await assert.rejects(qualifyDocumentStorageUploadBindings({loader:y.loader}),e=>/PRIMARY_UPLOAD/.test(e.message)&&!e.message.includes('private'));
  await new Promise(r=>setImmediate(r));assert.equal(y.capture.upload.destroyed,true);assert.equal(y.capture.upload.closed,true);
});

test('new candidate preserves reviewed one-attempt supervisor and explicitly separates all synthetic evidence',()=>{
  const c=buildDocumentStorageUploadQualificationSource(),m=c.manifest;
  assert.equal(m.root,'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-storage-upload-host-r01');
  assert.equal(m.sourceLimitMs,120000);assert.equal(m.sdkLimitMs,30000);
  for(const key of ['approved','executed','materialized','rootCreated','attemptMarkerCreated','nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(m[key],false);
  assert.ok(c.child.includes('await qualifyDocumentStorageUploadBindings({loader})'));
  assert.equal(c.child.includes('await qualifyDocumentFirestoreHostBindings'),false);
  assert.equal(c.child.includes("generateKeyPairSync('rsa'"),false);
  assert.ok(c.child.includes('INJECTED_AUTH_1|INJECTED_RESPONSE_1|MEMORY_BYTES_9'));
  assert.ok(c.runner.includes('ApprovedP6DocumentStorageUploadHostCheck'));assert.ok(c.runner.includes('RUN_STARTED'));
  assert.equal(c.runner.includes('key generation'),false);assert.ok(c.runner.includes('no keys or credentials'));
  assert.ok(c.runner.includes(m.childSha256));assert.ok(c.runner.includes(m.proofSha256));
  assert.equal(c.child.includes(');\\n      '),false,'no literal newline escape in generated code');
  assert.equal(hash(c.child),m.childSha256);assert.equal(hash(c.runner),m.runnerSha256);
  assert.equal(hash(fs.readFileSync(path.join(root,'tools/package6-document-firestore-host-r02-run.ps1'))),'0a145e46d5f89d96136f1b2cab5ae73aa899e2dc28e24bb73a457111f7742dbc');
});

test('changed source dependency is refused before candidate publication',()=>{
  const name=Object.keys(DOCUMENT_STORAGE_UPLOAD_QUALIFICATION_PINS)[0];
  assert.throws(()=>buildDocumentStorageUploadQualificationSource(n=>n===name?Buffer.from('drift'):fs.readFileSync(path.join(root,'tools',n))),/SOURCE_DENIED/);
});

