// INACTIVE CHECKED-PROJECTION CONTRACT. No SDK, HTTP, browser, dispatcher or IO
// implementation. The caller must supply qualified observations in a future
// approved host. This contract never turns model agreement into ownership.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {isCurrentDocumentObjectPlan} from './package6-document-flow-runtime-object-plan.mjs';
import {createDocumentFlowSessionContract,DOCUMENT_SESSION_SOURCE} from './package6-document-flow-runtime-session-contract.mjs';
const usedJournals=new WeakSet();
const FLAGS=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
const MISSING=Object.freeze(['NATIVE_SESSION_PUT_REQUEST_RESPONSE_AND_BYTE_ASSOCIATION','NATIVE_TERMINAL_STATUS_HEADER_BODY_PROJECTION',
  'CURRENT_BROWSER_RETURNS_STATUS_ONLY','ISOLATED_NATIVE_HTTP_ENDPOINT_AUTH_RETRY_REDIRECT_AND_TRANSPORT_CLOSURE',
  'REAL_JOURNAL_DURABILITY_AND_SAME_INSTANCE_PROVENANCE','INDEPENDENT_CONTENT_VERSION_OWNERSHIP_AND_APPROVED_CLEANUP']);
export const DOCUMENT_PUT_SOURCE=Object.freeze({resumableSha256:DOCUMENT_SESSION_SOURCE.resumableSha256,
  browserSha256:'d9e655421dc1abd78ebd7ec8c64f339c37ceb7c568a91d0cf098bbb18e7c426e'});
const denied=()=>Error('P6_DOCUMENT_PUT_CONTRACT_DENIED');
const hash=value=>createHash('sha256').update(value).digest('hex');
function object(v){if(!v||typeof v!=='object'||types.isProxy(v))throw denied();return v;}
function own(v,k){object(v);const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function exact(v,keys){object(v);if(![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)throw denied();
  return Object.freeze(Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(v,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw denied();return[k,d.value];})));}
function uriHash(v){if(typeof v!=='string'||!v.startsWith('https://')||v.length>8192||/[^\x21-\x7e]|[\\#]/.test(v)||v.slice(8).split(/[/?]/,1)[0].includes('@'))throw denied();
  const u=new URL(v);if(u.protocol!=='https:'||u.username||u.password||!u.hostname||u.hash)throw denied();return hash(v);}
function version(v){if(typeof v!=='string'||! /^[1-9][0-9]{0,15}$/.test(v)||!Number.isSafeInteger(Number(v))||String(Number(v))!==v)throw denied();return v;}
function checkedSession(plan,evidence){
  const e=exact(evidence,['request','response','returnedUri']);
  const c=createDocumentFlowSessionContract({source:DOCUMENT_SESSION_SOURCE,owner:plan.owner,sourceBucket:plan.objects[0].bucket,authorizationId:plan.request.authorizationId});
  const q=c.observeRequest(e.request),r=c.observeResponse(q,e.response),receipt=c.observeReturnedUri(r,e.returnedUri);c.close();return receipt;
}
function prepare(input){const row=exact(input,['plan','journal','sessionEvidence']);
  if(!isCurrentDocumentObjectPlan(row.plan)||row.plan.scope!=='CURRENT_DOCUMENT_TWO_OBJECT_PREPARATION')throw denied();
  return {plan:row.plan,journal:row.journal,session:checkedSession(row.plan,row.sessionEvidence)};
}
export function createDocumentFlowPutContract(input){
  const {plan,journal,session}=prepare(input);object(journal);if(usedJournals.has(journal))throw denied();
  const ports=Object.freeze(Object.fromEntries(['beforeObject','afterObject','sessionAssociation','diagnostic','fail'].map(k=>{
    const fn=own(journal,k);if(typeof fn!=='function'||types.isProxy(fn))throw denied();return[k,fn];})));
  let phase='NEW',busy=false,unsafe=false,closed=false,poisoned=false,pending=false,requestToken=null,journalToken=null,requestSha256=null,responseSha256=null,primary=null;
  function poison(code){unsafe=true;primary??=code;if(!poisoned){poisoned=true;try{Reflect.apply(ports.fail,journal,[]);}catch{}}}
  function fail(code){poison(code);throw denied();}
  function local(){if(unsafe||closed)fail('TERMINAL');for(const [k,fn]of Object.entries(ports))if(own(journal,k)!==fn)fail('PORT_DRIFT');}
  function port(k,args=[]){local();const result=Reflect.apply(ports[k],journal,args);local();return result;}
  function health(expectedPending,expectedObserved,expectedPlanned){
    const association=exact(port('sessionAssociation'),['requestSha256','responseSha256']);
    if(association.requestSha256!==session.requestSha256||association.responseSha256!==session.responseSha256)fail('SESSION_JOURNAL_MISMATCH');
    const d=port('diagnostic');
    if(own(d,'unsafe')!==false||own(d,'closed')!==false||own(d,'busy')!==false||own(d,'pending')!==expectedPending
      ||own(d,'observedObjectEvents')!==expectedObserved||own(d,'plannedObjectEvents')!==expectedPlanned)fail('JOURNAL_LIFECYCLE');
  }
  function operation(expected,fn){if(busy||unsafe||closed||phase!==expected)fail('ORDER_OR_REENTRY');busy=true;
    try{const result=fn();local();return result;}catch{poison('INVALID_OR_UNCERTAIN');throw denied();}finally{busy=false;}}
  function snapshotRequest(input){
    const r=exact(input,['method','uri','bucket','path','contentType','bytes']);
    if(r.method!=='PUT'||uriHash(r.uri)!==session.uriSha256||r.bucket!==plan.objects[0].bucket||r.path!==plan.objects[0].path||r.contentType!==plan.expectedBytes.contentType)fail('REQUEST_SCOPE');
    object(r.bytes);if(!Buffer.isBuffer(r.bytes)||Object.getPrototypeOf(r.bytes)!==Buffer.prototype||Reflect.ownKeys(r.bytes).length!==plan.expectedBytes.size)fail('REQUEST_BYTES');
    // Own byte descriptors only: never invoke user serialization or retain a
    // mutable caller buffer. This is observed input, not proof of sent bytes.
    const bytes=Buffer.from(Array.from({length:plan.expectedBytes.size},(_,i)=>{const n=own(r.bytes,String(i));if(!Number.isInteger(n)||n<0||n>255)fail('REQUEST_BYTES');return n;}));
    if(bytes.length!==9||hash(bytes)!==plan.expectedBytes.sha256)fail('REQUEST_BYTES');
    return Object.freeze({method:'PUT',uriSha256:session.uriSha256,bucket:r.bucket,path:r.path,contentType:r.contentType,size:bytes.length,bodySha256:hash(bytes),sessionRequestSha256:session.requestSha256,sessionResponseSha256:session.responseSha256});
  }
  function snapshotResponse(input){
    const r=exact(input,['status','requestUri','object']);
    // Fixed synthetic 200 expectation. Retained SDK accepts more statuses and
    // partial uploads can emit uploadFinished; neither qualifies a full PUT.
    if(r.status!==200||uriHash(r.requestUri)!==session.uriSha256)fail('TERMINAL_RESPONSE');
    const m=exact(r.object,['bucket','name','generation','metageneration','size','contentType','cacheControl','contentDisposition','metadata']);
    const tags=exact(m.metadata,['palUploadAuthorization','palSecurityStatus']);
    if(m.bucket!==plan.objects[0].bucket||m.name!==plan.objects[0].path||m.size!==String(plan.expectedBytes.size)||m.contentType!==plan.expectedBytes.contentType
      ||m.cacheControl!=='private, no-store, max-age=0'||m.contentDisposition!=='attachment; filename="'+plan.name+'"'
      ||tags.palUploadAuthorization!==plan.request.authorizationId||tags.palSecurityStatus!=='quarantine')fail('RESPONSE_SCOPE');
    version(m.generation);version(m.metageneration);
    // palSha256 belongs to the later metadata stage. It must not be invented
    // here as a server checksum or accepted as a substitute for observed bytes.
    return Object.freeze({status:200,uriSha256:session.uriSha256,requestSha256,object:Object.freeze({...m,metadata:tags})});
  }
  // Constructor reads only the existing session association. It does not add
  // a precursor, issue a session, write a grant or accept a foreign journal.
  usedJournals.add(journal);busy=true;try{health(0,1,1);}catch{throw denied();}finally{busy=false;}
  return Object.freeze({
    observeRequest(input){return operation('NEW',()=>{
      const snapshot=snapshotRequest(input);health(0,1,1);requestSha256=hash(JSON.stringify(snapshot));pending=true;phase='ADMITTING';
      journalToken=port('beforeObject',[{kind:'SOURCE_PUT',authorizationId:plan.request.authorizationId,requestSha256,sourceGeneration:null,sourceMetageneration:null}]);
      object(journalToken);if(Object.getPrototypeOf(journalToken)!==Object.prototype||Reflect.ownKeys(journalToken).length||!Object.isFrozen(journalToken))fail('JOURNAL_TOKEN');
      health(1,1,2);if(hash(JSON.stringify(snapshotRequest(input)))!==requestSha256)fail('REQUEST_CHANGED_DURING_ADMISSION');
      requestToken=Object.freeze(Object.create(null));phase='REQUEST_OBSERVED';return requestToken;
    });},
    observeResponse(token,input){return operation('REQUEST_OBSERVED',()=>{
      if(token!==requestToken)fail('REQUEST_TOKEN');const snapshot=snapshotResponse(input);health(1,1,2);
      responseSha256=hash(JSON.stringify(snapshot));
      if(port('afterObject',[journalToken,{responseSha256,generation:snapshot.object.generation,metageneration:snapshot.object.metageneration}])!==undefined)fail('JOURNAL_RETURN');
      health(0,2,2);pending=false;requestToken=null;journalToken=null;phase='MODEL_BOUND';
      return Object.freeze({requestSha256,responseSha256,uriSha256:session.uriSha256,generation:snapshot.object.generation,metageneration:snapshot.object.metageneration,modelAssociationMatched:true,...FLAGS});
    });},
    fail(){return fail('CALLER_REPORTED_FAILURE');},
    close(){if(closed)return;closed=true;if(busy||pending||phase!=='MODEL_BOUND'){poison('INCOMPLETE_CLOSE');throw denied();}},
    diagnostic:()=>Object.freeze({phase,busy,unsafe,closed,pending,requestSha256,responseSha256,uriSha256:session.uriSha256,primary,
      modelAssociationMatched:phase==='MODEL_BOUND'&&!unsafe,missing:MISSING,...FLAGS})
  });
}
