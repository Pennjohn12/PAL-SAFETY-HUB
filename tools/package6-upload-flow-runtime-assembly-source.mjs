// In-memory SOURCE assembly only. No SDK, filesystem port invocation, client,
// process, journal creation, object IO, deletion or execution authorization.
import {createHash} from 'node:crypto';
import vm from 'node:vm';
import {buildUploadFlowWitnessSource} from './package6-upload-flow-runtime-witness-source.mjs';
import {buildUploadFlowLedgerSource} from './package6-upload-flow-runtime-ledger-source.mjs';
import {buildUploadFlowJournalSource} from './package6-upload-flow-runtime-journal-source.mjs';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function buildUploadFlowRuntimeAssemblySource(){
  const parts=[buildUploadFlowWitnessSource(),buildUploadFlowLedgerSource(),buildUploadFlowJournalSource()];
  const body=parts.map(part=>part.source.replace(/^import .*;\r?\n/gm,'')).join('\n');
  const source=`// INACTIVE. Future host supplies separately qualified native ports ONLY
// under its own exact execution approval. Source/model pass is not durability.
import assert from 'node:assert/strict';
import {isDeepStrictEqual} from 'node:util';
import {cleanupOwnedManifest} from '../tests/rules-affected-keys-fixture-ownership.mjs';
import {prepareUploadFlowRuntimePlan,createUploadFlowQualificationJournal,validateUploadFlowWritePaths,uploadFlowDocumentPaths,planUploadFlowExpectedRecord} from './package6-upload-flow-runtime-plan.mjs';
import {bindUploadFlowOwnedReadback} from './package6-upload-flow-runtime-owned-readback.mjs';
import {checkUploadFlowCopyReadback} from './package6-upload-flow-runtime-object-readback.mjs';
import {prepareUploadOwnedDeleteRequests} from './package6-upload-flow-runtime-delete-contract.mjs';
import {createUploadFlowObjectLifecycle} from './package6-upload-flow-runtime-object-lifecycle.mjs';
import {bindUploadFlowOwnedDelete} from './package6-upload-flow-runtime-owned-delete.mjs';
${body}
export function createUploadFlowRuntimeAssembly({owner,nowMillis,Timestamp,db,env,fromProto,io,isServerTimestamp,isIncrement,isDelete}){
  const plan=prepareUploadFlowRuntimePlan({owner,nowMillis,Timestamp});
  if(!Number.isSafeInteger(nowMillis)||nowMillis<0||![isServerTimestamp,isIncrement,isDelete,fromProto].every(fn=>typeof fn==='function'))throw Error('P6_UPLOAD_ASSEMBLY_SCOPE_DENIED');
  let ledger,witness,writer,journal,objectLifecycle,closed=false,unsafe=false,busy=false,readers=0,transactionReaders=0,cleanupAttempted=false,cleanupComplete=false;
  const failures=[],readbacks=new Set(),deleteObservers=new Set();
  let resourceHealth=null,checkingHealth=false;
  function note(phase){unsafe=true;if(!failures.includes(phase))failures.push(phase);}
  function shutdown(){
    closed=true;
    try{if(objectLifecycle)objectLifecycle.close();}catch{note('OBJECT_CLOSE');}
    for(const binding of readbacks)try{binding.close();}catch{note('READBACK_CLOSE');}
    for(const binding of deleteObservers)try{binding.close();}catch{note('DELETE_CLOSE');}
    // Do not cancel an in-flight native commit witness or close its journal
    // underneath observation. Leave this uncertainty for supervised shutdown.
    if(busy||readers||transactionReaders){note('BUSY_CLOSE');return;}
    try{if(witness)witness.cancel();}catch{note('WITNESS_CLOSE');}
    try{if(writer)writer.close();}catch{note('JOURNAL_CLOSE');}
  }
  try{
    // Observer install is before any seed dispatch. Dynamic audit admission
    // comes from the ledger's fsynced journal path, never an arbitrary regex.
    witness=installUploadFlowCommitWitness(db,{env,fromProto,allowed:path=>!!ledger&&ledger.paths().includes(path)});
    writer=createUploadFlowJournalWriter({file:FILE,io});
    journal=createUploadFlowQualificationJournal(plan,{create:writer.create,append:writer.append});
    ledger=createUploadFlowRuntimeLedger({plan,db,witness,journal,isServerTimestamp,isIncrement,isDelete,
      isTimestamp:value=>value instanceof Timestamp,
      readTimestamp:value=>({seconds:value.seconds,nanoseconds:value.nanoseconds}),earliestMillis:nowMillis,assertCleanupOpen:requireOpen});
    objectLifecycle=createUploadFlowObjectLifecycle({plan,journal:line=>writer.append(line),assertOpen:requireOpen});
  }catch{note('CONSTRUCT');shutdown();throw Error('P6_UPLOAD_ASSEMBLY_CREATE_FAILED|'+failures.join('|'));}
  function requireOpen(){
    if(closed||unsafe)throw Error('P6_UPLOAD_ASSEMBLY_CLOSED');
    if([...readbacks].some(binding=>{const d=binding.diagnostic();return d.unsafe||d.closureFailure;})
      ||[...deleteObservers].some(binding=>binding.diagnostic().unsafe)){note('RETAINED_RESOURCE_UNSAFE');throw Error('P6_UPLOAD_ASSEMBLY_RESOURCE_HEALTH_DENIED');}
    if(resourceHealth){
      if(checkingHealth){note('HEALTH_REENTRY');throw Error('P6_UPLOAD_ASSEMBLY_RESOURCE_HEALTH_DENIED');}
      checkingHealth=true;try{
        const result=resourceHealth();
        if(result!==true){
          // Refuse asynchronous/thenable assertions BEFORE dispatch. Observe
          // native Promise rejection without invoking an arbitrary then getter.
          try{Promise.prototype.then.call(result,()=>{},()=>{});}catch{}
          throw Error('P6_UPLOAD_ASSEMBLY_RESOURCE_HEALTH_DENIED');
        }
      }catch{note('RESOURCE_HEALTH');throw Error('P6_UPLOAD_ASSEMBLY_RESOURCE_HEALTH_DENIED');}finally{checkingHealth=false;}
    }
    if(objectLifecycle?.diagnostic().unsafe)note('OBJECT_UNSAFE');if(closed||unsafe)throw Error('P6_UPLOAD_ASSEMBLY_CLOSED');
  }
  async function action(operation,readOnly=false,cleanup=false){
    // The reviewed finalizer reads intake+grant with Promise.all. Those reads
    // may overlap; writes/witness scopes must remain exclusive and bounded.
    requireOpen();if(cleanupAttempted)throw Error('P6_UPLOAD_ASSEMBLY_CLEANUP_CONSUMED');if(busy||(!readOnly&&readers)||readers>=plan.maxDocumentPaths){note('REENTRY');throw Error('P6_UPLOAD_ASSEMBLY_REENTRY');}
    if(readOnly)readers++;else busy=true;
    try{const value=await operation();if(!(cleanup&&cleanupComplete&&closed&&!unsafe))requireOpen();return value;}
    catch(error){note('ACTION');throw error;}
    finally{if(readOnly)readers--;else busy=false;}
  }
  const references=new WeakMap();
  function dataOnly(value,depth=0,budget={nodes:0}){
    if(++budget.nodes>512||depth>16)throw Error('P6_UPLOAD_ASSEMBLY_SNAPSHOT_DENIED');
    if(value===null||typeof value==='boolean'||(typeof value==='number'&&Number.isFinite(value)))return value;
    if(typeof value==='string'&&value.length<=65536)return value;
    if(value instanceof Timestamp){
      // Timestamp is an explicitly trusted native type supplied by the future
      // pinned host, not a generic object/getter allowance. Reject subclasses
      // and own accessors; its public native prototype getters remain allowed.
      if(Object.getPrototypeOf(value)!==Timestamp.prototype)throw Error('P6_UPLOAD_ASSEMBLY_SNAPSHOT_DENIED');
      for(const key of Reflect.ownKeys(value))if(!Object.hasOwn(Object.getOwnPropertyDescriptor(value,key),'value'))throw Error('P6_UPLOAD_ASSEMBLY_SNAPSHOT_DENIED');
      const cloned=new Timestamp(value.seconds,value.nanoseconds);
      if(Object.getPrototypeOf(cloned)!==Timestamp.prototype||cloned.seconds!==value.seconds||cloned.nanoseconds!==value.nanoseconds)throw Error('P6_UPLOAD_ASSEMBLY_SNAPSHOT_DENIED');
      return Object.freeze(cloned);
    }
    if(Array.isArray(value)){
      const length=Object.getOwnPropertyDescriptor(value,'length')?.value;
      if(Object.getPrototypeOf(value)!==Array.prototype||!Number.isSafeInteger(length)||length>512||Reflect.ownKeys(value).length!==length+1)throw Error('P6_UPLOAD_ASSEMBLY_SNAPSHOT_DENIED');
      const result=[];for(let i=0;i<length;i++){
        const d=Object.getOwnPropertyDescriptor(value,String(i));
        if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error('P6_UPLOAD_ASSEMBLY_SNAPSHOT_DENIED');
        result.push(dataOnly(d.value,depth+1,budget));
      }
      return result;
    }
    if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw Error('P6_UPLOAD_ASSEMBLY_SNAPSHOT_DENIED');
    const result={};for(const key of Reflect.ownKeys(value)){
      const d=Object.getOwnPropertyDescriptor(value,key);
      if(typeof key!=='string'||['__proto__','constructor','prototype'].includes(key)||!d?.enumerable||!Object.hasOwn(d,'value'))throw Error('P6_UPLOAD_ASSEMBLY_SNAPSHOT_DENIED');
      result[key]=dataOnly(d.value,depth+1,budget);
    }
    return result;
  }
  function snapshotOnly(snapshot){
    requireOpen();const exists=snapshot.exists;if(typeof exists!=='boolean')throw Error('P6_UPLOAD_ASSEMBLY_SNAPSHOT_DENIED');
    const data=exists?dataOnly(snapshot.data()):undefined;
    const updateTime=exists?dataOnly(snapshot.updateTime):undefined;requireOpen();
    // Never return native DocumentSnapshot.ref/firestore/get capabilities.
    return Object.freeze({exists,data:()=>{requireOpen();return exists?dataOnly(data):undefined;},updateTime});
  }
  function ref(path){
    requireOpen();const target=ledger.capture.doc(path);
    const result=Object.freeze({path:target.path,id:target.id,
      get:()=>action(async()=>snapshotOnly(await target.get()),true),update:value=>action(()=>target.update(value)),
      collection:name=>({doc:id=>ref(path+'/'+name+'/'+id)})});
    references.set(result,target);return result;
  }
  function nativeRef(reference){requireOpen();const value=references.get(reference);if(!value)throw Error('P6_UPLOAD_ASSEMBLY_REFERENCE_DENIED');return value;}
  const capture=Object.freeze({projectId:plan.project,doc:ref,collection:name=>({doc:id=>ref(name+'/'+id)}),
    runTransaction:(callback,settings)=>action(()=>ledger.capture.runTransaction(async tx=>{
      requireOpen();let active=true,pendingReads=0,readFailure=false;
      const current=()=>{if(!active)throw Error('P6_UPLOAD_ASSEMBLY_TRANSACTION_CLOSED');requireOpen();};
      const get=r=>{
        const result=(async()=>{let counted=false;
          try{current();if(pendingReads>=plan.maxDocumentPaths)throw Error('P6_UPLOAD_ASSEMBLY_TRANSACTION_READ_LIMIT');
            const target=nativeRef(r);pendingReads++;transactionReaders++;counted=true;
            const value=await tx.get(target);current();return snapshotOnly(value);}
          catch(error){readFailure=true;throw error;}finally{if(counted){pendingReads--;transactionReaders--;}}})();
        // Observe rejected abandoned reads without turning their returned
        // promises into success. They cannot publish after callback expiry.
        result.catch(()=>{});return result;
      };
      try{
        const result=await callback(Object.freeze({get,
          create:(r,v)=>{current();tx.create(nativeRef(r),v);current();},
          set:(r,v,o)=>{current();tx.set(nativeRef(r),v,o);current();},
          update:(r,v)=>{current();tx.update(nativeRef(r),v);current();}}));
        current();if(pendingReads||readFailure)throw Error('P6_UPLOAD_ASSEMBLY_TRANSACTION_READ_UNSETTLED');return result;
      }finally{active=false;}
    },settings))});
  async function preview({receipt,source,destination}){
    const captured=dataOnly(receipt),bindings=[];let failed=false;
    try{
      for(const [index,options]of [source,destination].entries()){
        const binding=bindUploadFlowOwnedReadback({...options,plan,index});bindings.push(binding);readbacks.add(binding);requireOpen();
      }
      const documentPaths=ledger.paths();
      if(documentPaths.length!==plan.expectedFinalDocumentCount)throw Error('P6_UPLOAD_ASSEMBLY_MANIFEST_INCOMPLETE');
      await ledger.validate();requireOpen();
      for(const path of documentPaths){const snapshot=await db.doc(path).get();requireOpen();if(snapshot.exists!==true)throw Error('P6_UPLOAD_ASSEMBLY_MANIFEST_INCOMPLETE');}
      const left=await bindings[0].read();requireOpen();const right=await bindings[1].read();requireOpen();
      checkUploadFlowCopyReadback(plan,{receipt:captured,source:left.snapshot,destination:right.snapshot,sourceBytes:left.bytes,destinationBytes:right.bytes});
      await ledger.validate();requireOpen();
      if(bindings.some(b=>{const d=b.diagnostic();return d.unsafe||d.pending||d.closureFailure;}))throw Error('P6_UPLOAD_ASSEMBLY_READBACK_UNSAFE');
      const observations=[left.snapshot,right.snapshot].map(row=>({bucket:row.bucket,path:row.path,generation:row.generation,metageneration:row.metageneration,size:row.size,contentType:row.contentType,sha256:plan.expectedBytes.sha256}));
      return Object.freeze({candidate:prepareUploadOwnedDeleteRequests(plan,observations),documentPaths:Object.freeze(documentPaths),
        contentAndVersionsMatch:true,ownershipCredit:false,cleanupReady:false,executionReady:false});
    }catch(error){failed=true;throw error;}
    finally{
      let issue=false;for(const binding of bindings){try{binding.close();}catch{issue=true;}const d=binding.diagnostic();if(d.closureFailure||(!failed&&d.unsafe))issue=true;}
      if(issue){note('READBACK_CLOSE');if(!failed)throw Error('P6_UPLOAD_ASSEMBLY_READBACK_CLOSE_FAILED');}
    }
  }
  return Object.freeze({plan,
    // Trusted host lifetime assertion, not caller-supplied ownership evidence.
    // One registration only; it must synchronously return true, not a Promise,
    // and must not reenter us. This sentinel is NOT evidence of ownership.
    bindResourceHealthCheck(check){requireOpen();if(resourceHealth||typeof check!=='function'){note('HEALTH_BINDING');throw Error('P6_UPLOAD_ASSEMBLY_RESOURCE_HEALTH_DENIED');}resourceHealth=check;requireOpen();},
    // Do not expose ledger.cleanup(): document deletes MUST NOT precede the
    // not-yet-qualified whole object/document ownership + closure gate.
    seed:()=>action(()=>ledger.seed()),
    capture,
    validateDocuments:()=>action(()=>ledger.validate()),
    createSourceObject:(options,operation)=>action(()=>objectLifecycle.create(options,operation)),
    patchSourceObject:(options,operation)=>action(()=>objectLifecycle.metadata(options,operation)),
    copySourceObject:(options,operation)=>action(()=>objectLifecycle.copy(options,operation)),
    witnessedCopyReceipt(){requireOpen();return objectLifecycle.receipt();},
    bindReadback(options){requireOpen();const binding=bindUploadFlowOwnedReadback({...options,plan});readbacks.add(binding);
      return Object.freeze({read:()=>action(()=>binding.read()),close:()=>binding.close(),diagnostic:()=>binding.diagnostic()});},
    prepareCleanupPreview:options=>action(()=>preview(options)),
    // Future separately approved host only. Tests supply memory ports. Never
    // accept a caller receipt/preview as an owned lifecycle or cleanup permit.
    cleanupFixture:({source,destination,deletions})=>action(async()=>{
      cleanupAttempted=true;const bindings=[];let failed=false;
      try{
        const receipt=objectLifecycle.receipt(),checked=await preview({receipt,source,destination});requireOpen();
        if(!Array.isArray(deletions)||deletions.length!==2)throw Error('P6_UPLOAD_ASSEMBLY_DELETE_SCOPE_DENIED');
        const cleanupScope=()=>{requireOpen();if(bindings.some(binding=>binding.diagnostic().unsafe)){note('DELETE_UNSAFE');throw Error('P6_UPLOAD_ASSEMBLY_DELETE_SCOPE_DENIED');}};
        for(let index=0;index<2;index++){
          const binding=bindUploadFlowOwnedDelete({...deletions[index],candidate:checked.candidate,index,assertOpen:cleanupScope});
          bindings.push(binding);deleteObservers.add(binding);
        }
        // Seal mutation witnesses/journal BEFORE the first irreversible call.
        // A failed close prevents all deletes. Actual durability remains a
        // native qualification, not something an injected true can establish.
        try{objectLifecycle.close();}catch{note('OBJECT_CLOSE');throw Error('P6_UPLOAD_ASSEMBLY_CLOSURE_UNCERTAIN');}
        try{witness.cancel();}catch{note('WITNESS_CLOSE');throw Error('P6_UPLOAD_ASSEMBLY_CLOSURE_UNCERTAIN');}
        try{writer.close();}catch{note('JOURNAL_CLOSE');throw Error('P6_UPLOAD_ASSEMBLY_CLOSURE_UNCERTAIN');}requireOpen();
        if(objectLifecycle.diagnostic().unsafe||writer.diagnostic().unsafe||!writer.diagnostic().closed||writer.diagnostic().lines!==8)throw Error('P6_UPLOAD_ASSEMBLY_CLOSURE_UNCERTAIN');
        for(const index of [1,0]){await ledger.validate();cleanupScope();await bindings[index].remove();cleanupScope();}
        // The existing ledger rechecks every admitted document and uses exact
        // lastUpdateTime conditions. Partial cleanup is failure, never replay.
        await ledger.cleanup();requireOpen();
      }catch(error){failed=true;throw error;}
      finally{
        let issue=false;for(const binding of bindings){try{binding.close();}catch{issue=true;}if(binding.diagnostic().pending||binding.diagnostic().unsafe)issue=true;}
        if(issue){note('DELETE_CLOSE');if(!failed)throw Error('P6_UPLOAD_ASSEMBLY_DELETE_CLOSE_FAILED');}
      }
      requireOpen();cleanupComplete=true;closed=true;return Object.freeze({fixtureRecordsAbsent:true,fixtureObjectVersionsAbsent:true,executionReady:false,nativeQualified:false});
    },false,true),
    close(){shutdown();if(failures.some(p=>p.endsWith('_CLOSE')))throw Error('P6_UPLOAD_ASSEMBLY_CLOSE_FAILED');},
    diagnostic(){return Object.freeze({closed,unsafe,busy,readers,transactionReaders,cleanupAttempted,cleanupComplete,resourceHealthBound:resourceHealth!==null,failures:Object.freeze([...failures]),
      retained:Object.freeze({readbacks:Object.freeze([...readbacks].map(binding=>binding.diagnostic())),deletions:Object.freeze([...deleteObservers].map(binding=>binding.diagnostic()))}),
      journal:writer.diagnostic(),objects:objectLifecycle.diagnostic(),documentWrites:ledger.writes(),documentPaths:Object.freeze(ledger.paths()),
      documentBind:ledger.diagnostic(),native:ledger.nativeDiagnostic(),observer:ledger.observerDiagnostic(),witness:ledger.witnessDiagnostic(),
      executionReady:false,ownershipQualified:false,cleanupReady:false,transportVerified:false});}
  });
}
`;
  new vm.Script(source.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,''));
  return Object.freeze({source,manifest:Object.freeze({sha256:sha(source),parts:Object.freeze(parts.map(p=>p.manifest.sha256)),
    executionReady:false,nativeQualified:false,cleanupReady:false,
    missing:Object.freeze(['NATIVE_PORT_AND_ROUTING_CLOSURE','NATIVE_OBJECT_PROVENANCE_AND_DURABILITY_QUALIFICATION','CONDITIONAL_DELETE_NATIVE_SEAM_QUALIFICATION','INDEPENDENT_TRANSPORT_AND_PROCESS_SHUTDOWN'])})});
}
