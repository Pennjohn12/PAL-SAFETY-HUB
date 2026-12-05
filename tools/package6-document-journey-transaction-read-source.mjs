// Source-only adaptation of the consumed R06 transport. Retained Transaction
// reuses its request tag across getSingleFn calls; a tag is not one RPC identity.
// No SDK graph, transport, database, or native stream is constructed here.
import {createHash} from 'node:crypto';
const hash=s=>createHash('sha256').update(s).digest('hex');
export const JOURNEY_R06_TRANSPORT_SHA256='b49440c93cd88f93a9d4ce580cbeb27c47a4129e1d15901b13272dfbeab6a88d';
export function adaptJourneyTransactionReads(source){
 if(typeof source!=='string'||hash(source)!==JOURNEY_R06_TRANSPORT_SHA256)throw Error('P6_TRANSACTION_READ_SOURCE_PIN');
 const edits=[];const once=(before,after)=>{if(source.split(before).length!==2)throw Error('P6_TRANSACTION_READ_SOURCE_SHAPE');source=source.replace(before,()=>after);edits.push(Object.freeze({before,after}));};
 once('const streams=new Set(),tags=new Set(),activeReads=new Map();','const streams=new Set(),tagReads=new Map(),activeReads=new Map();');
 once('  const hooks={',`  function claimRead(name,request,tag,read){
    const previous=tagReads.get(tag),transaction=Object.hasOwn(request,'transaction')?own(request,'transaction'):null;
    const start=Object.hasOwn(request,'newTransaction');
    const documents=name==='batchGetDocuments'?own(request,'documents'):[];
    if(previous){
      // Concurrent distinct reads share one transaction tag in the retained SDK.
      // Each has its own one-use transport attempt and stream association.
      // No restart, pre-start continuation, document replay or token change.
      if(name!=='batchGetDocuments'||previous.name!==name||!previous.transactional||!previous.startRead.ended||start||!Buffer.isBuffer(transaction))fail('TAG_CONTINUATION');
      if(previous.token&&!previous.token.equals(transaction))fail('TRANSACTION_CHANGED');
      if(documents.some(path=>previous.documents.has(path)))fail('DOCUMENT_REPLAY');
      if(!previous.token)previous.token=Buffer.from(transaction);
      for(const path of documents)previous.documents.add(path);
    }else{
      if(transaction)fail('TRANSACTION_WITHOUT_START');
      tagReads.set(tag,{name,transactional:name==='batchGetDocuments'&&start,token:null,documents:new Set(documents),startRead:read});
    }
    read.ended=false;
  }
  const hooks={`);
 once('tag.length>128||tags.has(tag)', 'tag.length>128');
 once("tags.add(tag);const read={name,retried:false,provisional:null};activeReads.set(tag,read);", "const wireTag='p6-read-'+readCalls,read={name,retried:false,provisional:null};activeReads.set(wireTag,read);");
 once('const admitted=Reflect.apply(backendRequest,backendGuard,[name,request]);state();','const admitted=Reflect.apply(backendRequest,backendGuard,[name,request]);state();claimRead(name,admitted,tag,read);');
 once('function end(){ended=true;settle();}','function end(){ended=true;read.ended=true;settle();}');
 once('original.requestStream,db,[name,false,admitted,tag]','original.requestStream,db,[name,false,admitted,wireTag]');
 once('activeReads.delete(tag);pending--;','activeReads.delete(wireTag);pending--;');
 return Object.freeze({source,edits:Object.freeze(edits),sha256:hash(source),bytes:Buffer.byteLength(source),
  sourceOnly:true,executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false});
}
