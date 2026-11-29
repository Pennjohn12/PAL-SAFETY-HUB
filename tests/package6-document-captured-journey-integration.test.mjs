// One composed actual-app fixture, not SDK/HTTP/browser/Storage acceptance.
// Reuse the reviewed hash-pinned factory fixture construction only; never run
// that file's existing tests or create another DB/process/ownership framework.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {createDocumentFlowJourneySessionObserverPreparation} from '../tools/package6-document-flow-runtime-session-observer-source.mjs';
import {prepareDocumentFlowObjectPlan} from '../tools/package6-document-flow-runtime-object-plan.mjs';
import {createDocumentObjectJournalBinding} from '../tools/package6-document-flow-runtime-object-journal-binding.mjs';
import {bindUploadFlowOwnedFileRequests} from '../tools/package6-upload-flow-runtime-owned-file-binding.mjs';
import {createUploadFlowRewriteClosureCandidate} from '../tools/package6-upload-flow-runtime-rewrite-closure-model.mjs';
import {checkUploadFlowCopyReadback} from '../tools/package6-upload-flow-runtime-object-readback.mjs';
import {createDocumentFlowPutContract} from '../tools/package6-document-flow-runtime-put-contract.mjs';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);
const parent=path.join(root,'tests/package6-document-flow-runtime-firestore-factory-source.test.mjs');
const text=fs.readFileSync(parent,'utf8');
assert.equal(createHash('sha256').update(text).digest('hex'),'ead1f07585fc7032c855fb0a6266833ec3ce41273c2c0b9573c28fe108336413');
const end=text.indexOf("test('retained native query/docs/ref source pins match without imports'");assert.ok(end>0);
const prefix=text.slice(0,end).replaceAll('import.meta.url',JSON.stringify(pathToFileURL(parent).href));
const {fixture,journey}=await import('data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {fixture,journey};').toString('base64'));
const invocation='12345678-1234-4567-89ab-123456789abc';
async function capturedFixture(){
  const x=await fixture(),storage=x.f.storage,originalBucket=storage.bucket.bind(storage),sessionObservers=[];
  const objects={plan:null,bridge:null,sessionEvidence:null,putObserver:null,putReceipt:null,metadataObservers:[],copyObservers:[],copyReceipt:null};
  let active=null;
  const client={async request(request){
    assert.ok(active);assert.equal(x.events.at(-1),'journal-fsync');
    const [uri]=await active.raw.createResumableUpload(active.spec);
    const response={status:200,headers:[{name:'Location',value:uri}],data:{}};
    const {validateStatus,...projection}=request;
    objects.sessionEvidence={request:projection,response:{status:response.status,locationHeaders:response.headers},returnedUri:uri};
    return response;
  }};
  storage.authClient=client;storage.retryOptions={autoRetry:false,maxRetries:0};
  storage.bucket=name=>{
    const bucket=originalBucket(name);
    return {...bucket,file(p,options){
      const raw=bucket.file(p,options);
      return {...raw,async createResumableUpload(spec){
        objects.plan=prepareDocumentFlowObjectPlan({journeyPlan:x.plan,authorizationId:spec.metadata.metadata.palUploadAuthorization});
        objects.bridge=createDocumentObjectJournalBinding({plan:objects.plan,journal:x.journal});
        const file={storage,bucket:{name,parent:storage},name:p,async createResumableUpload(s){
          assert.equal(active,null);active={raw,spec:s};
          try{
            const response=await client.request({method:'POST',url:`https://storage.googleapis.com/upload/storage/v1/b/${name}/o`,
              params:{name:p,uploadType:'resumable',ifGenerationMatch:0},
              data:{cacheControl:s.metadata.cacheControl,contentDisposition:s.metadata.contentDisposition,metadata:{...s.metadata.metadata}},
              headers:{'X-Upload-Content-Type':s.metadata.contentType,Origin:s.origin,'User-Agent':'synthetic composed fixture',
                'x-goog-api-client':`gl-node/22.23.2 gccl/8.4.0-cjs gccl-invocation-id/${invocation}`,'x-goog-gcs-idempotency-token':invocation},validateStatus:()=>true});
            return [response.headers[0].value];
          }finally{active=null;}
        }};
        const observer=createDocumentFlowJourneySessionObserverPreparation({plan:x.plan,journal:x.journal,binding:x.binding,ledger:x.ledger,
          file,storage,authClient:client,authorizationId:spec.metadata.metadata.palUploadAuthorization});
        sessionObservers.push(observer);return observer.run(spec);
      }};
    }};
  };
  return {...x,sessionObservers,objects};
}

// Synthetic Storage service seam around the SAME existing object map. Actual
// app calls enter the existing strict metadata/copy witnesses; protocol
// responses are explicitly produced by the fake service, never by a File
// target or a later unrelated readback. Native wiring remains UNQUALIFIED.
function attachMetadataCopy(x,{corruptMetadataResponse=false,mutateCopyOptionsDuringAdmission=false}={}){
  const storage=x.f.storage,originalBucket=storage.bucket.bind(storage),files=new WeakMap(),lastMetadata=new Map();
  const project=(value,bucket)=>Object.fromEntries(['bucket','name','generation','metageneration','size','contentType','cacheControl','metadata']
    .map(key=>[key,key==='bucket'?bucket:structuredClone(value[key])]));
  storage.bucket=name=>{
    const bucket=originalBucket(name);
    return {...bucket,file(p,options){
      const raw=bucket.file(p,options),key=name+'/'+p;
      const api={...raw,async getMetadata(){const result=await raw.getMetadata();lastMetadata.set(key,project(result[0],name));return result;},
        async setMetadata(patch){
          const before=lastMetadata.get(key);assert.ok(before,'use actual earlier app read, no added metadata RPC');
          assert.equal(String(options?.generation),before.generation);
          let result;
          class File{request_(request,callback){
            assert.equal(x.events.at(-1),'journal-fsync');
            raw.setMetadata(request.json).then(value=>{result=value;const response=project(value[0],name);
              if(corruptMetadataResponse)response.generation=String(Number(response.generation)+1);
              lastMetadata.set(key,response);callback(null,response,{});},error=>callback(error));
          }}
          const b={name,parent:storage},file=Object.assign(new File(),{bucket:b,storage,name:p,generation:Number(before.generation),baseUrl:'/o',id:encodeURIComponent(p)});
          const observer=bindUploadFlowOwnedFileRequests({plan:x.objects.plan,kind:'metadata',before,file,FileType:File,bucket:b,storage,
            expectedRequest:File.prototype.request_,journal:x.objects.bridge.append});x.objects.metadataObservers.push(observer);
          let primary;
          try{await new Promise((resolve,reject)=>file.request_({method:'PATCH',uri:'',qs:{generation:Number(before.generation)},json:patch},e=>e?reject(e):resolve()));observer.take();return result;}
          catch(error){primary=error;throw error;}finally{try{observer.close();}catch(error){if(!primary)throw error;}}
        },
        async copy(target,spec){
          const before=lastMetadata.get(key);assert.ok(before);assert.ok(files.has(target));
          assert.equal(String(options?.generation),before.generation);
          const source={bucket:name,path:p,generation:before.generation,metageneration:before.metageneration,size:Number(before.size),contentType:before.contentType,sha256:before.metadata.palSha256};
          const observer=createUploadFlowRewriteClosureCandidate({plan:x.objects.plan,source,journal(line){
            const admitted=x.objects.bridge.append(line);
            if(mutateCopyOptionsDuringAdmission&&JSON.parse(line).kind==='PLANNED_REWRITE')spec.metadata.injectedDrift='must never reach copy';
            return admitted;
          },
            request(request,callback){
              assert.equal(x.events.at(-1),'journal-fsync');
              // Dispatch the witness's private checked snapshot. The original
              // application options may have changed in an admission callback.
              const admitted={...request.json,preconditionOpts:{ifSourceGenerationMatch:request.qs.sourceGeneration,ifGenerationMatch:request.qs.ifGenerationMatch}};
              raw.copy(files.get(target),admitted,'SYNTHETIC_TERMINAL_RESOURCE').then(result=>callback(null,result[1]),error=>callback(error));
            }});
          x.objects.copyObservers.push(observer);observer.begin();let primary;
          try{
            await new Promise((resolve,reject)=>observer.invoke({method:'POST',uri:`/o/${encodeURIComponent(p)}/rewriteTo/b/${target.bucket.name}/o/${encodeURIComponent(target.name)}`,
              qs:{sourceGeneration:Number(before.generation),ifGenerationMatch:spec.preconditionOpts.ifGenerationMatch},
              json:{contentType:spec.contentType,cacheControl:spec.cacheControl,metadata:spec.metadata},headers:{}},e=>e?reject(e):resolve()));
            x.objects.copyReceipt=observer.take();return [target];
          }catch(error){primary=error;throw error;}finally{try{observer.cancel();}catch(error){if(!primary)throw error;}}
        }
      };files.set(api,raw);return api;
    }};
  };
}

function attachPut(x,{statusOnly=false,lostAcknowledgement=false}={}){
  const original=x.f.put.bind(x.f);
  x.f.put=async(uri,bytes,contentType)=>{
    const {plan,sessionEvidence}=x.objects;
    const observer=createDocumentFlowPutContract({plan,journal:x.journal,sessionEvidence});x.objects.putObserver=observer;
    const token=observer.observeRequest({method:'PUT',uri,bucket:plan.objects[0].bucket,path:plan.objects[0].path,contentType,bytes});
    assert.equal(x.events.at(-1),'journal-fsync');
    try{
      const response=await original(uri,bytes,contentType,'SYNTHETIC_TERMINAL_RESOURCE');
      if(lostAcknowledgement)throw Error('SYNTHETIC_PUT_ACK_LOST');
      x.objects.putReceipt=observer.observeResponse(token,{status:response.status,requestUri:uri,object:statusOnly?undefined:response.data});
      return {status:response.status};
    }catch(error){try{observer.fail();}catch{}throw error;}
  };
}

function compareObjects(x){
  const entries=x.f.objectEntries();assert.equal(entries.length,2);
  const rows=x.objects.plan.objects.map(p=>{const entry=entries.find(e=>e.path===p.bucket+'/'+p.path);assert.ok(entry);
    const m=entry.metadata;return {bytes:entry.bytes,snapshot:{bucket:p.bucket,path:p.path,generation:m.generation,metageneration:m.metageneration,
      size:Number(m.size),contentType:m.contentType,cacheControl:m.cacheControl,metadata:m.metadata}};});
  return checkUploadFlowCopyReadback(x.objects.plan,{receipt:x.objects.copyReceipt,source:rows[0].snapshot,destination:rows[1].snapshot,
    sourceBytes:rows[0].bytes,destinationBytes:rows[1].bytes});
}

test('session-only integration retains the default fake PUT response without inventing object witnesses',async()=>{
  const x=await capturedFixture(),approval=await journey(x);await x.ledger.validate();
  assert.equal(x.ledger.diagnostic().applicationWrites,31);assert.equal(x.ledger.diagnostic().trackedPaths,13);
  assert.equal(x.ledger.diagnostic().auditPaths,8);assert.equal(x.factory.diagnostic().adds,1);assert.equal(x.factory.diagnostic().updates,1);
  assert.equal(x.records.get('sensitiveDownloadApprovals/'+approval.approvalId).state,'consumed');
  assert.equal(x.sessionObservers.length,1);assert.equal(x.sessionObservers[0].diagnostic().modelCompleted,true);
  const association=x.sessionObservers[0].diagnostic().association;
  assert.deepEqual(x.journal.sessionAssociation(),{requestSha256:association.requestSha256,responseSha256:association.responseSha256});
  assert.equal(x.journal.diagnostic().observedObjectEvents,1,'session is NOT a PUT/object creation witness');
  assert.equal(x.journal.diagnostic().plannedWrites,31);assert.equal(x.journal.diagnostic().pending,0);
  assert.equal(x.f.objectEntries().length,2);assert.equal(x.f.counts().deleteAttempts,0);
  for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(x.sessionObservers[0].diagnostic()[key],false);
  assert.equal(x.lines.some(line=>line.includes('https://upload.example.invalid')),false);
  for(const observer of x.sessionObservers)observer.close();x.close();
});

test('complete app journey binds all FOUR object stages to the same journal and exact bytes/versions',async()=>{
  const x=await capturedFixture();attachMetadataCopy(x);attachPut(x);const approval=await journey(x);await x.ledger.validate();
  assert.equal(x.ledger.diagnostic().applicationWrites,31);assert.equal(x.ledger.diagnostic().trackedPaths,13);assert.equal(x.ledger.diagnostic().auditPaths,8);
  assert.equal(x.records.get('sensitiveDownloadApprovals/'+approval.approvalId).state,'consumed');
  assert.equal(x.journal.diagnostic().observedObjectEvents,4);assert.equal(x.journal.diagnostic().pending,0);assert.equal(x.journal.diagnostic().unsafe,false);
  assert.equal(x.journal.diagnostic().plannedWrites,31);assert.equal(x.lines.length,41);
  assert.equal(x.f.counts().puts,1);assert.equal(x.f.counts().metadataUpdates,1);assert.equal(x.f.counts().copies,1);assert.equal(x.f.counts().deleteAttempts,0);
  assert.deepEqual(compareObjects(x),{contentAndVersionsMatch:true,ownershipCredit:false,cleanupReady:false,executionReady:false});
  for(const d of [x.scope,x.objects.putObserver.diagnostic(),x.objects.bridge.diagnostic(),x.sessionObservers[0].diagnostic()])
    for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(d[key],false);
  assert.equal(x.lines.some(line=>line.includes('https://upload.example.invalid')||line.includes('%PDF-test')),false);
  x.objects.putObserver.close();x.objects.bridge.close();for(const observer of x.sessionObservers)observer.close();x.close();
});

test('copy dispatch uses the admitted immutable request when original options change during journal admission',async()=>{
  const x=await capturedFixture();attachMetadataCopy(x,{mutateCopyOptionsDuringAdmission:true});attachPut(x);await journey(x);
  const destination=x.f.objectEntries().find(e=>e.path.startsWith(x.objects.plan.objects[1].bucket+'/'));
  assert.equal(Object.hasOwn(destination.metadata.metadata,'injectedDrift'),false);
  assert.equal(compareObjects(x).contentAndVersionsMatch,true);x.objects.putObserver.close();x.objects.bridge.close();for(const observer of x.sessionObservers)observer.close();x.close();
});

test('committed PUT with missing terminal resource or lost acknowledgement cannot reach finalization or release',async()=>{
  for(const options of [{statusOnly:true},{lostAcknowledgement:true}]){
    const x=await capturedFixture();attachMetadataCopy(x);attachPut(x,options);await assert.rejects(journey(x));
    assert.equal(x.f.counts().puts,1);assert.equal(x.f.counts().metadataUpdates,0);assert.equal(x.f.counts().copies,0);assert.equal(x.f.counts().deleteAttempts,0);
    assert.equal(x.f.objectEntries().length,1);assert.equal(x.journal.diagnostic().observedObjectEvents,1);assert.equal(x.journal.diagnostic().pending,1);
    assert.equal(x.journal.diagnostic().unsafe,true);assert.equal(x.objects.putObserver.diagnostic().modelAssociationMatched,false);
    assert.equal([...x.records.keys()].some(p=>p.startsWith('sensitiveDownloadApprovals/')),false);
    assert.throws(()=>x.objects.putObserver.close());assert.throws(()=>x.close());
  }
});

test('metadata version mismatch blocks copy and approval after the fake metadata write',async()=>{
  const x=await capturedFixture();attachMetadataCopy(x,{corruptMetadataResponse:true});attachPut(x);await assert.rejects(journey(x));
  assert.equal(x.f.counts().puts,1);assert.equal(x.f.counts().metadataUpdates,1);assert.equal(x.f.counts().copies,0);assert.equal(x.f.counts().deleteAttempts,0);
  assert.equal(x.journal.diagnostic().observedObjectEvents,2);assert.equal(x.journal.diagnostic().pending,1);
  assert.equal([...x.records.keys()].some(p=>p.startsWith('sensitiveDownloadApprovals/')),false);assert.throws(()=>x.close());
});
