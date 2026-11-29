// SOURCE ONLY. No SDK import, native hook, stream/client construction or IO on
// import. The operation below is for a separately approved isolated child.
// It exercises ONE collected Upload using an injected auth port and response.
// This is deliberately NOT GoogleAuth/Gaxios/node-fetch/HTTP qualification.
import {createHash} from 'node:crypto';
import {Readable} from 'node:stream';
import {types} from 'node:util';
import {prepareDocumentFlowJourneyPlan} from './package6-document-flow-runtime-plan.mjs';
import {prepareDocumentFlowObjectPlan} from './package6-document-flow-runtime-object-plan.mjs';
import {createDocumentFlowJourneyJournal} from './package6-document-flow-runtime-journal.mjs';
import {createDocumentFlowSessionContract,DOCUMENT_SESSION_SOURCE} from './package6-document-flow-runtime-session-contract.mjs';
const hash=v=>createHash('sha256').update(v).digest('hex');
const flags=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
  googleAuthQualified:false,gaxiosQualified:false,nodeFetchResponseQualified:false,httpQualified:false,
  journeyQualified:false,durabilityQualified:false});
const deny=()=>{throw Error('P6_STORAGE_UPLOAD_QUALIFICATION_DENIED');};
function own(v,k){if(!v||types.isProxy(v))return deny();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))return deny();return d.value;}
const responseState=new WeakMap();
class InjectedResponse {
  constructor(config,data){responseState.set(this,{url:String(config.url)});this.config=config;this.data=data;this.headers={};}
  get status(){return 200;}
  get url(){return responseState.get(this).url;}
  get redirected(){return false;}
}
function syntheticSetup(){
  const owner='p6document-'+'a'.repeat(32),authorizationId='synthetic-native-upload-only';
  const journey=prepareDocumentFlowJourneyPlan({owner,sourceBucket:'synthetic-upload-only-source',scanBucket:'synthetic-upload-only-scan'});
  const plan=prepareDocumentFlowObjectPlan({journeyPlan:journey,authorizationId});
  const lines=[];let fdOpen=false,closes=0,fsyncs=0;
  const journal=createDocumentFlowJourneyJournal(journey,{
    openSync(file,mode,permissions){if(fdOpen||file!==journey.journalFile||mode!=='wx'||permissions!==0o600)return deny();fdOpen=true;return 41;},
    writeSync(fd,bytes){if(!fdOpen||fd!==41||!Buffer.isBuffer(bytes))return deny();lines.push(bytes.toString('utf8'));return bytes.length;},
    fsyncSync(fd){if(!fdOpen||fd!==41)return deny();fsyncs++;},
    closeSync(fd){if(!fdOpen||fd!==41)return deny();fdOpen=false;closes++;}
  });
  // Explicit synthetic precursors ONLY. This is not an actual issuer invocation
  // or application write and cannot qualify the full document journey.
  const precursor=journal.before({kind:'JOURNEY_WRITE',paths:['publicIntakeUploadAuthorizations/'+authorizationId,journey.intakePath],requestSha256:hash('synthetic grant input')});
  journal.after(precursor,hash('synthetic grant reply'));
  const invocation='12345678-1234-4567-89ab-123456789abc';
  const uri='https://upload-only.example.invalid/session/synthetic-fixed-session';
  const request={method:'POST',url:'https://storage.googleapis.com/upload/storage/v1/b/'+journey.sourceBucket+'/o',
    params:{name:plan.objects[0].path,uploadType:'resumable',ifGenerationMatch:0},
    data:{cacheControl:'private, no-store, max-age=0',contentDisposition:'attachment; filename="synthetic-document.pdf"',
      metadata:{palUploadAuthorization:authorizationId,palSecurityStatus:'quarantine'}},
    headers:{'X-Upload-Content-Type':'application/pdf',Origin:'*','User-Agent':'synthetic-upload-only',
      'x-goog-api-client':'gl-node/22.23.2 gccl/8.4.0-cjs gccl-invocation-id/'+invocation,'x-goog-gcs-idempotency-token':invocation}};
  const response={status:200,locationHeaders:[{name:'Location',value:uri}]},sessionEvidence={request,response,returnedUri:uri};
  const session=createDocumentFlowSessionContract({source:DOCUMENT_SESSION_SOURCE,owner,sourceBucket:journey.sourceBucket,authorizationId});
  const req=session.observeRequest(request),res=session.observeResponse(req,response),receipt=session.observeReturnedUri(res,uri);session.close();
  const token=journal.beforeObject({kind:'SESSION_POST',authorizationId,requestSha256:receipt.requestSha256,sourceGeneration:null,sourceMetageneration:null});
  journal.afterObject(token,{responseSha256:receipt.responseSha256,generation:null,metageneration:null});
  return {journey,plan,journal,sessionEvidence,lines,io:()=>({fdOpen,closes,fsyncs})};
}

export async function qualifyDocumentStorageUploadBindings({loader}){
  let stage='INSTALL',primary=null,host,fixture,body,requestCount=0,readBytes=0,readChunks=0,responseCount=0,prepared=false,completed=false;
  const closure=[];let currentResponse;
  try{
    loader.install();stage='EXPORTS';const modules=loader.collect();loader.assertCurrent();
    if(Reflect.ownKeys(modules).length!==1||typeof own(own(modules,'resumable-upload.js'),'Upload')!=='function')return deny();
    const d=loader.diagnostic();if(d.phase!=='COLLECTED'||d.unsafe||d.pending!==0||d.requiredExports!==1||d.ownedHookCount!==4||d.restoredHookCount!==0)return deny();
    stage='SYNTHETIC_SETUP';fixture=syntheticSetup();
    const {plan,journal,sessionEvidence}=fixture;
    const client={async request(request){
      if(this!==client||requestCount++||own(request,'method')!=='PUT'||own(request,'url')!==sessionEvidence.returnedUri)return deny();
      body=own(request,'body');if(!(body instanceof Readable)||types.isProxy(body)||journal.diagnostic().pending!==1)return deny();
      const admitted=JSON.parse(fixture.lines.at(-1));if(admitted.kind!=='PLANNED_OBJECT_SOURCE_PUT'||fixture.io().fsyncs!==fixture.lines.length)return deny();
      const chunks=[];
      // This is an INJECTED memory consumer. No fetch/auth/HTTP implementation
      // is called and its read count must not be presented as socket receipt.
      for await(const chunk of body){
        if(!Buffer.isBuffer(chunk)||++readChunks>9||readBytes+chunk.length>9)return deny();
        chunks.push(Buffer.from(chunk));readBytes+=chunk.length;
      }
      if(readBytes!==9||!Buffer.concat(chunks).equals(Buffer.from('%PDF-test'))||!body.readableEnded)return deny();
      const data={kind:'storage#object',bucket:plan.objects[0].bucket,name:plan.objects[0].path,generation:'100',metageneration:'1',size:'9',
        contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',contentDisposition:'attachment; filename="synthetic-document.pdf"',
        metadata:{palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine'}};
      responseCount++;currentResponse=new InjectedResponse({...request,url:new URL(request.url)},data);return currentResponse;
    }};
    stage='HOST';host=loader.prepareHost({plan,journal,sessionEvidence,authClient:client,responsePrototype:InjectedResponse.prototype});prepared=true;
    loader.assertCurrent();stage='UPLOAD';await host.run();loader.assertCurrent();
    stage='POSTFLIGHT';const h=host.diagnostic(),o=h.observer,w=o?.publicWriter;
    if(h.unsafe||!h.settled||!h.localStreamClosed||o?.unsafe||!o?.modelAssociationMatched||!o.rawResponseCaptured||o.pendingPromises!==0
      ||o.requestCalls!==1||o.authCalls!==1||o.handlerCalls!==1||o.suppliedBytes!==9||o.receipt?.generation!=='100'||o.receipt?.metageneration!=='1'
      ||w?.starts!==1||!w.startSettled||w.writeCalls!==1||w.endCalls!==1||w.writeCallbacks!==1||w.endCallbacks!==1||!w.finished||!w.closed
      ||!o.readerContainment?.settled||!o.readerContainment.bodyCloseObserved||!o.readerContainment.requestSettled
      ||o.upstreamWait?.pendingWaits!==0||requestCount!==1||responseCount!==1||readBytes!==9||currentResponse.data.size!==9
      ||journal.diagnostic().pending!==0||journal.diagnostic().observedObjectEvents!==2||fixture.lines.length!==7)return deny();
    completed=true;
  }catch{primary=stage;}
  finally{
    // No retries or alternate completion. Pending native work remains a failure
    // for the outer approved process supervisor to contain and record.
    try{if(host)host.close();}catch{closure.push('HOST_CLOSE');}
    try{if(fixture)fixture.journal.close();}catch{closure.push('JOURNAL_CLOSE');}
    try{loader.assertCurrent();}catch{closure.push('LOADER_POSTFLIGHT');}
    try{loader.close();}catch{closure.push('LOADER_CLOSE');}
    try{const d=loader.diagnostic();if(d.unsafe||d.phase!=='CLOSED'||d.pending!==0||d.restoredHookCount!==d.ownedHookCount
      ||(prepared&&(d.ownedHookCount!==4||d.restoredHookCount!==4)))closure.push('LOADER_RESTORATION');}catch{closure.push('LOADER_DIAGNOSTIC');}
    if(fixture&&(fixture.io().fdOpen||fixture.io().closes!==1))closure.push('MEMORY_JOURNAL_CLOSURE');
  }
  if(primary||closure.length||!completed)throw Error('P6_STORAGE_UPLOAD_HOST_PRIMARY_'+(primary||'NONE')+'|CLOSURE_'+(closure.length?'FAILED':'PASS'));
  return Object.freeze({...flags,exports:1,uploads:1,injectedRequests:1,injectedResponses:1,memoryReadBytes:9,
    restoredHooks:4,localStreamClosed:1,syntheticPrecursorWrites:2,memoryJournalRows:7,realBackendCalls:0,
    scope:'UPLOAD_CLASS_AND_OWNED_HOOKS_WITH_INJECTED_AUTH_RESPONSE_ONLY'});
}

