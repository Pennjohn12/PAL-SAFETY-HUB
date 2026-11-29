// INACTIVE SOURCE / INJECTED MODEL ONLY. No SDK import or installation on import.
// The approved host must independently qualify these retained Firestore 9.3.1
// methods, singleton default converter, receiver provenance and exclusive use.
// collection-reference.js 1ab67e36: add calls this.doc() once, then ref.create.
// document-reference.js dcd24d93: create preserves its receiver and WriteResult.
// types.js f72a49ad: the singleton default converter returns its argument.
// Custom converters are deliberately unsupported: do not call them an extra
// time or assume raw create input equals their serialized output.
import {types} from 'node:util';

const reserved = new WeakSet(), failed = new WeakSet();
const nativeThen = Promise.prototype.then;
const denied = () => Error('P6_DOCUMENT_ADD_HOOK_DENIED');
const flags = Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
function object(value) {
  if (!value || !['object','function'].includes(typeof value) || types.isProxy(value)) throw denied();
  return value;
}
function own(value,key) {
  object(value); const d=Object.getOwnPropertyDescriptor(value,key);
  if (!d || !Object.hasOwn(d,'value')) throw denied(); return d.value;
}
function descriptor(value,key,kind) {
  object(value); const d=Object.getOwnPropertyDescriptor(value,key);
  if (!d || typeof d[kind]!=='function' || types.isProxy(d[kind]) || (kind==='value' && !Object.hasOwn(d,'value'))) throw denied();
  return Object.freeze({...d});
}
function same(a,b) {
  return !!a && !!b && ['value','get','set','writable','enumerable','configurable'].every(k=>a[k]===b[k]);
}
function promise(value) {
  object(value);
  if (!types.isPromise(value) || Object.getPrototypeOf(value)!==Promise.prototype || Object.hasOwn(value,'constructor')) throw denied();
  return value;
}

// This composes with createDocumentFlowOperationBinding, not a parallel ledger.
// One owned collection, one native allocation, one create, one operation. Only
// instance shadows are installed; no prototype or converter is mutated. Native
// transport retries and callbacks after restoration remain separate host gates.
export function installDocumentFlowOwnedAddHook({collection,binding,contract}) {
  object(collection); object(binding); object(contract);
  if(reserved.has(collection)||failed.has(collection))throw denied();
  const cp=own(contract,'collectionPrototype'),rp=own(contract,'referencePrototype');
  const db=own(contract,'firestore'),converter=own(contract,'defaultConverter');
  const add=descriptor(cp,'add','value'),doc=descriptor(cp,'doc','value');
  const create=descriptor(rp,'create','value'),path=descriptor(rp,'path','get');
  const convert=descriptor(converter,'toFirestore','value');
  // Exact host-provided method identities, never stringification as provenance.
  if(add.value!==own(contract,'add')||doc.value!==own(contract,'doc')||create.value!==own(contract,'create')
    ||path.get!==own(contract,'pathGetter')||convert.value!==own(contract,'identityToFirestore'))throw denied();
  const run=descriptor(binding,'run','value').value,stop=descriptor(binding,'close','value').value;
  const bd=descriptor(binding,'diagnostic','value').value;
  object(db);object(cp);object(rp);
  let active=null,closed=false,unsafe=false,completed=0,primary=null,closure=[],restored=false,poisoned=false;
  const patches=[];
  function poison(phase) {
    unsafe=true;failed.add(collection);primary??=phase;
    if(!poisoned){poisoned=true;try{Reflect.apply(stop,binding,[]);}catch{closure.push('BINDING_CLOSE');}}
  }
  function fail(phase){poison(phase);throw denied();}
  // Failure from a retained wrapper must also poison a successor that already
  // acquired the collection after a successful restoration. No generation may
  // erase an earlier observer's late uncertainty by changing its binding port.
  function safe(){if(unsafe||closed||failed.has(collection))fail('TERMINAL');}
  function methodsUnchanged(){
    if(!same(Object.getOwnPropertyDescriptor(cp,'add'),add)||!same(Object.getOwnPropertyDescriptor(cp,'doc'),doc)
      ||!same(Object.getOwnPropertyDescriptor(rp,'create'),create)||!same(Object.getOwnPropertyDescriptor(rp,'path'),path)
      ||!same(Object.getOwnPropertyDescriptor(converter,'toFirestore'),convert))fail('METHOD_DRIFT');
  }
  const options=own(collection,'_queryOptions');
  function collectionUnchanged(){
    object(collection);methodsUnchanged();
    if(Object.getPrototypeOf(collection)!==cp||own(collection,'_firestore')!==db
      ||own(collection,'_queryOptions')!==options||own(options,'converter')!==converter)fail('COLLECTION_DRIFT');
  }
  function referenceUnchanged(ref){
    object(ref);methodsUnchanged();
    if(Object.getPrototypeOf(ref)!==rp||own(ref,'_firestore')!==db||own(ref,'_converter')!==converter
      ||Object.hasOwn(ref,'path')||(active?.ref===ref&&active.pathObject!==own(ref,'_path')))fail('REFERENCE_DRIFT');
  }
  function patch(target,key,fn){
    object(target);if(Object.hasOwn(target,key)||!Object.isExtensible(target))fail('SHADOW_CONFLICT');
    const d={value:fn,enumerable:false,writable:false,configurable:true};
    Object.defineProperty(target,key,d);patches.push({target,key,descriptor:d});
  }
  function checkPatches(){
    for(const p of patches)if(!same(Object.getOwnPropertyDescriptor(p.target,p.key),p.descriptor))fail('SHADOW_DRIFT');
  }
  function restore(){
    if(restored)return;
    for(const p of [...patches].reverse()){
      // Never overwrite another writer's descriptor to disguise a conflict.
      if(!same(Object.getOwnPropertyDescriptor(p.target,p.key),p.descriptor)){
        closure.push('RESTORE_CONFLICT');poison('RESTORE');continue;
      }
      if(!Reflect.deleteProperty(p.target,p.key)){closure.push('RESTORE_FAILED');poison('RESTORE');}
    }
    restored=patches.every(p=>!Object.hasOwn(p.target,p.key));
    if(restored&&!unsafe)reserved.delete(collection);
  }
  function healthyBinding(){
    const d=Reflect.apply(bd,binding,[]);safe();
    if(own(d,'unsafe')!==false||own(d,'closed')!==false||own(d,'active')!==false||own(d,'preparing')!==false)fail('BINDING_LIFECYCLE');
  }
  function finish(op){
    const done=()=>{if(active===op)active=null;closed=true;restore();};
    if(op?.pending&&!op.finished)Reflect.apply(nativeThen,op.pending,[done,done]);
    else done();
  }
  function allocated(...args){
    try{
      safe();const op=active;
      if(this!==collection||!op||op.phase!=='ADD'||op.allocated||args.length)fail('ALLOCATION_ORDER');
      op.allocated=true;collectionUnchanged();checkPatches();
      const ref=Reflect.apply(doc.value,this,args);safe();collectionUnchanged();checkPatches();
      referenceUnchanged(ref);op.pathObject=own(ref,'_path');op.ref=ref;
      // Native path accessor identity is checked above. Its _path/relativeName
      // provenance is a required HOST qualification, not claimed by this file.
      const actualPath=Reflect.apply(path.get,ref,[]);safe();referenceUnchanged(ref);checkPatches();
      if(typeof actualPath!=='string'||!/^sensitiveDownloadApprovals\/[A-Za-z0-9_-]{1,180}$/.test(actualPath))fail('APPROVAL_PATH');
      op.path=actualPath;
      patch(ref,'create',function(...input){
        try{
          safe();if(this!==ref||active!==op||op.phase!=='ADD'||op.created||input.length!==1||input[0]!==op.data)fail('CREATE_ORDER');
          op.created=true;referenceUnchanged(ref);collectionUnchanged();checkPatches();
          const pending=Reflect.apply(run,binding,[{kind:'JOURNEY',writes:[{kind:'create',path:actualPath,value:input[0],merge:false}],action:()=>{
            safe();referenceUnchanged(ref);collectionUnchanged();checkPatches();
            if(op.dispatched)fail('DUPLICATE_CREATE');op.dispatched=true;
            return Reflect.apply(create.value,ref,input);
          }}]);
          promise(pending);
          op.pending=Reflect.apply(nativeThen,pending,[result=>{op.finished=true;safe();referenceUnchanged(ref);checkPatches();op.settled=true;return result;},error=>{op.finished=true;poison('CREATE');throw error;}]);
          // Observe rejection even if a malformed add implementation ignores it.
          Reflect.apply(nativeThen,op.pending,[undefined,()=>undefined]);
          return op.pending;
        }catch(error){poison('CREATE');throw error;}
      });
      return ref;
    }catch(error){poison('ALLOCATION');throw error;}
  }
  function hookedAdd(...args){
    let op;
    try{
      safe();if(this!==collection||active||completed||args.length!==1)fail('ADD_ORDER');
      op={phase:'ADD',data:args[0],allocated:false,created:false,dispatched:false,settled:false,ref:null,path:null,pending:null};active=op;
      collectionUnchanged();checkPatches();healthyBinding();
      const result=Reflect.apply(add.value,this,args);
      promise(result);
      return Reflect.apply(nativeThen,result,[value=>{
        try{
          safe();collectionUnchanged();checkPatches();
          if(!op.allocated||!op.created||!op.dispatched||!op.settled||value!==op.ref)fail('ADD_RESULT');
          referenceUnchanged(op.ref);
          if(Reflect.apply(path.get,op.ref,[])!==op.path)fail('RETURNED_PATH_DRIFT');
          safe();referenceUnchanged(op.ref);collectionUnchanged();checkPatches();healthyBinding();
          op.phase='RETURNED';active=null;closed=true;restore();
          if(unsafe)throw denied();completed++;return value;
        }catch(error){poison('ADD_SETTLEMENT');finish(op);throw error;}
      },error=>{poison('ADD');finish(op);throw error;}]);
    }catch(error){
      poison('ADD');
      // A caught/rethrown synchronous error may follow a dispatched async create.
      // Keep shadows until that known operation settles; never claim it stopped.
      if(op)finish(op);
      throw error;
    }
  }
  // Validate before taking the lease or making any instance change.
  collectionUnchanged();if(Object.hasOwn(collection,'add')||Object.hasOwn(collection,'doc')||!Object.isExtensible(collection))throw denied();
  reserved.add(collection);
  try{patch(collection,'add',hookedAdd);patch(collection,'doc',allocated);}
  catch(error){poison('INSTALL');closed=true;restore();throw error;}
  return Object.freeze({
    close(){if(closed)return;if(failed.has(collection)&&!unsafe)poison('PRIOR_GENERATION');if(active){poison('CLOSE_DURING_ADD');throw denied();}closed=true;restore();if(unsafe)throw denied();},
    diagnostic:()=>Object.freeze({active:active!==null,phase:active?.phase??null,completed,unsafe:unsafe||failed.has(collection),closed,restored,primary,closure:Object.freeze([...closure]),...flags,
      missing:Object.freeze(['NATIVE_METHOD_RECEIVER_PATH_AND_DEFAULT_CONVERTER_PROVENANCE','EXCLUSIVE_NATIVE_HOST_INSTALLATION',
        'NATIVE_TRANSPORT_RETRY_AND_LATE_CALLBACK_CONTAINMENT','REAL_BACKEND_JOURNAL_AND_PROCESS_CLOSURE'])})
  });
}
