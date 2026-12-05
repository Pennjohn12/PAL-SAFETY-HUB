import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {prepareDocumentFlowJourneyPlan} from '../tools/package6-document-flow-runtime-plan.mjs';
import {prepareDocumentFlowObjectPlan} from '../tools/package6-document-flow-runtime-object-plan.mjs';
import {createDocumentFlowJourneyJournal} from '../tools/package6-document-flow-runtime-journal.mjs';
import {createDocumentObjectJournalBinding} from '../tools/package6-document-flow-runtime-object-journal-binding.mjs';
import {bindUploadFlowOwnedFileRequests} from '../tools/package6-upload-flow-runtime-owned-file-binding.mjs';
import {createUploadFlowRewriteClosureCandidate} from '../tools/package6-upload-flow-runtime-rewrite-closure-model.mjs';
const {initialScanMetadata,initialScanPath}=createRequire(import.meta.url)('../functions-public-intake/initial-scan-policy.js');
// Reuse existing SOURCE fixture only; none of that file's tests is imported or
// executed. The response/transport/IO ports remain explicitly synthetic.
const text=fs.readFileSync(new URL('./package6-document-flow-runtime-object-plan.test.mjs',import.meta.url),'utf8');
const start=text.indexOf('function fixture('),end=text.indexOf("\ntest('current branded",start);
assert.ok(start>=0&&end>start);
const sourceFixture=new Function('prepareDocumentFlowJourneyPlan','prepareDocumentFlowObjectPlan','initialScanMetadata','initialScanPath',
  text.slice(start,end)+';return fixture;')(prepareDocumentFlowJourneyPlan,prepareDocumentFlowObjectPlan,initialScanMetadata,initialScanPath);
const requestSha256='a'.repeat(64),responseSha256='b'.repeat(64);
function fixture({seedObjects=true,failFlush}={}){
  const x=sourceFixture(),lines=[],events=[];let flushes=0,metadataCalls=0,copyCalls=0;
  const journal=createDocumentFlowJourneyJournal(x.journey,{openSync:()=>9,writeSync(fd,bytes){assert.equal(fd,9);lines.push(bytes.toString());events.push('write');return bytes.length;},
    fsyncSync(){events.push('fsync');if(++flushes===failFlush)throw Error('PRIVATE_FSYNC');},closeSync(){}});
  const docToken=journal.before({kind:'JOURNEY_WRITE',paths:['publicIntakeUploadAuthorizations/'+x.plan.request.authorizationId,x.journey.intakePath],requestSha256});journal.after(docToken,responseSha256);
  if(seedObjects){
    // Explicit modeled precursor observations, NOT a native session or PUT
    // witness and NOT new ownership credit from the following bridge.
    for(const kind of ['SESSION_POST','SOURCE_PUT']){
      const token=journal.beforeObject({kind,authorizationId:x.plan.request.authorizationId,requestSha256,sourceGeneration:null,sourceMetageneration:null});
      journal.afterObject(token,{responseSha256,generation:kind==='SOURCE_PUT'?'123':null,metageneration:kind==='SOURCE_PUT'?'1':null});
    }
  }
  const bridge=createDocumentObjectJournalBinding({plan:x.plan,journal});
  function metadata({lost=false}={}){
    const storage={},bucket={name:x.source.bucket,parent:storage};
    const before={bucket:x.source.bucket,name:x.source.path,generation:'123',metageneration:'1',size:'9',contentType:x.source.contentType,
      cacheControl:x.source.cacheControl,metadata:{palUploadAuthorization:x.plan.request.authorizationId,palSecurityStatus:'quarantine'}};
    const after={...before,metageneration:'2',metadata:{...x.source.metadata}};
    class File{request_(raw,callback){metadataCalls++;assert.equal(events.at(-1),'fsync');if(lost)return callback(Error('PRIVATE_ACK_LOST'));callback(null,after,{});}}
    const file=new File();Object.assign(file,{bucket,storage,name:x.source.path,generation:123,baseUrl:'/o',id:encodeURIComponent(x.source.path)});
    const binding=bindUploadFlowOwnedFileRequests({plan:x.plan,kind:'metadata',before,file,FileType:File,bucket,storage,expectedRequest:File.prototype.request_,journal:bridge.append});
    let error;
    file.request_({method:'PATCH',uri:'',qs:{generation:123},json:{cacheControl:x.source.cacheControl,metadata:{...x.source.metadata}}},e=>error=e);
    if(error)throw error;return binding.take();
  }
  function copy(){
    const witness=createUploadFlowRewriteClosureCandidate({plan:x.plan,source:x.identity,journal:bridge.append,
      request:(request,callback)=>{copyCalls++;assert.equal(events.at(-1),'fsync');callback(null,x.response);}});
    witness.begin();let error;witness.invoke(x.request,e=>error=e);if(error)throw error;return witness.take();
  }
  return {...x,journal,bridge,lines,metadata,copy,calls:()=>({metadataCalls,copyCalls})};
}
test('actual current metadata/copy witnesses feed the same durable-journal model once, not raw append',()=>{
  const x=fixture();assert.equal(x.metadata().sourceGeneration,'123');assert.equal(x.copy().destination.generation,'456');
  assert.deepEqual(x.calls(),{metadataCalls:1,copyCalls:1});assert.equal(x.bridge.diagnostic().completed,2);
  assert.equal(x.journal.diagnostic().plannedWrites,2);assert.equal(x.journal.diagnostic().plannedObjectEvents,4);
  assert.equal(x.journal.diagnostic().observedObjectEvents,4);assert.equal(x.journal.diagnostic().pending,0);assert.equal(x.lines.length,11);
  for(const row of x.lines.map(JSON.parse).filter(r=>r.kind?.startsWith('PLANNED_OBJECT_')))assert.match(row.requestSha256,/^[a-f0-9]{64}$/);
  assert.equal(x.bridge.diagnostic().ownershipCredit,false);assert.equal(x.journal.diagnostic().cleanupReady,false);
  x.bridge.close();x.journal.close();
});
test('bridge never invents missing session or PUT observations to allow metadata dispatch',()=>{
  const x=fixture({seedObjects:false});assert.throws(()=>x.metadata());assert.equal(x.calls().metadataCalls,0);
  assert.equal(x.journal.diagnostic().observedObjectEvents,0);assert.equal(x.bridge.diagnostic().unsafe,true);
});
test('prewrite fsync failure stops actual modeled metadata request with no retry',()=>{
  const x=fixture({failFlush:8});assert.throws(()=>x.metadata());assert.equal(x.calls().metadataCalls,0);
  assert.equal(x.journal.diagnostic().unsafe,true);assert.throws(()=>x.metadata());assert.equal(x.calls().metadataCalls,0);
});
test('lost metadata acknowledgement preserves pending journal and bridge instead of copy or cleanup',()=>{
  const x=fixture();assert.throws(()=>x.metadata({lost:true}));assert.equal(x.journal.diagnostic().pending,1);
  assert.equal(x.bridge.diagnostic().pending,true);assert.throws(()=>x.bridge.close());assert.throws(()=>x.copy());
  assert.deepEqual(x.calls(),{metadataCalls:1,copyCalls:0});assert.equal(typeof x.bridge.cleanup,'undefined');
});
test('old/private/raw rows cannot become current object journal evidence',()=>{
  for(const row of [{kind:'PLANNED_SOURCE_METADATA'}, {kind:'PLANNED_REWRITE',url:'PRIVATE_URL'}, {kind:'SOURCE_CREATE'}]){
    const x=fixture();assert.throws(()=>x.bridge.append(JSON.stringify(row)+'\n'));
    assert.equal(x.journal.diagnostic().plannedObjectEvents,2);assert.equal(x.lines.join('').includes('PRIVATE_URL'),false);
    assert.equal(x.bridge.diagnostic().unsafe,true);
  }
});

test('diagnostic closure or reentry blocks journal admission before dispatch',()=>{
  for(const action of ['close','reenter']){
    const x=sourceFixture();let bridge,beforeCalls=0;
    const journal={beforeObject(){beforeCalls++;return {};},afterObject(){},diagnostic(){
      try{if(action==='close')bridge.close();else bridge.append('{}\n');}catch{}
      return {unsafe:false,closed:false};
    }};
    bridge=createDocumentObjectJournalBinding({plan:x.plan,journal});
    assert.throws(()=>bridge.append('{}\n'));
    assert.equal(beforeCalls,0);assert.equal(bridge.diagnostic().unsafe,true);
  }
});
