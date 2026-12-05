// INACTIVE SOURCE ONLY. No SDK import, global patch, client, network or IO.
// Canonical approval consume is {state:'consumed',consumedAt:serverTimestamp()}.
// Retained Firestore9.3.1 DocumentReference.update388-397 forwards its actual
// receiver into WriteBatch.update, returning the original WriteResult. Object
// form WriteBatch.update335-415 never invokes toFirestore. No converter is called
// here. Other update shapes, fields and preconditions are outside this seam.
import {types} from 'node:util';
export const DOCUMENT_UPDATE_SOURCE_PINS=Object.freeze({
  documentReference:'dcd24d93593bede17c163fd5523d9b51475db2503e682dc40cdb084344f7a9d1',
  writeBatch:'c6334726bbc29afdb8c7649a272bbd9be6af96415f9c1ace97d5d935dd70f8fb'
});
const reserved=new WeakSet(),failed=new WeakSet(),then=Promise.prototype.then;
const denied=()=>Error('P6_DOCUMENT_UPDATE_HOOK_DENIED');
function object(v){if(!v||!['object','function'].includes(typeof v)||types.isProxy(v))throw denied();return v;}
function own(v,key){object(v);const d=Object.getOwnPropertyDescriptor(v,key);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function method(v,key,kind='value'){
  object(v);const d=Object.getOwnPropertyDescriptor(v,key);
  if(!d||typeof d[kind]!=='function'||types.isProxy(d[kind]))throw denied();return Object.freeze({...d});
}
const same=(a,b)=>!!a&&!!b&&['value','get','set','enumerable','writable','configurable'].every(k=>a[k]===b[k]);

export function installDocumentFlowOwnedUpdateHook({reference,binding,contract}){
  object(reference);object(binding);object(contract);
  if(reserved.has(reference)||failed.has(reference))throw denied();
  const proto=own(contract,'referencePrototype'),db=own(contract,'firestore'),converter=own(contract,'defaultConverter');
  const sentinel=object(own(contract,'serverTimestamp'));
  const update=method(proto,'update'),path=method(proto,'path','get'),convert=method(converter,'toFirestore');
  if(update.value!==own(contract,'update')||path.get!==own(contract,'pathGetter')||convert.value!==own(contract,'identityToFirestore'))throw denied();
  const run=method(binding,'run').value,stop=method(binding,'close').value,diagnostic=method(binding,'diagnostic').value;
  const pathObject=own(reference,'_path');
  const sentinelProto=Object.getPrototypeOf(sentinel),sentinelKeys=Reflect.ownKeys(sentinel);
  object(sentinelProto);
  const sentinelDescriptors=sentinelKeys.map(key=>[key,Object.getOwnPropertyDescriptor(sentinel,key)]);
  let busy=false,closed=false,unsafe=false,poisoned=false,restored=false,completed=0,primary=null,closure=[],installed=false;
  function poison(code){unsafe=true;failed.add(reference);primary??=code;if(!poisoned){poisoned=true;try{Reflect.apply(stop,binding,[]);}catch{closure.push('BINDING_CLOSE');}}}
  function fail(code){poison(code);throw denied();}
  function safe(){if(unsafe||closed||failed.has(reference))fail('TERMINAL');}
  function unchanged(){
    if(Object.getPrototypeOf(reference)!==proto||own(reference,'_firestore')!==db||own(reference,'_converter')!==converter
      ||own(reference,'_path')!==pathObject||Object.hasOwn(reference,'path')
      ||!same(Object.getOwnPropertyDescriptor(proto,'update'),update)||!same(Object.getOwnPropertyDescriptor(proto,'path'),path)
      ||!same(Object.getOwnPropertyDescriptor(converter,'toFirestore'),convert))fail('REFERENCE_DRIFT');
    if(Object.getPrototypeOf(sentinel)!==sentinelProto||Reflect.ownKeys(sentinel).length!==sentinelKeys.length
      ||sentinelDescriptors.some(([key,d])=>!same(Object.getOwnPropertyDescriptor(sentinel,key),d)))fail('SENTINEL_DRIFT');
    if(installed&&!same(Object.getOwnPropertyDescriptor(reference,'update'),shadow))fail('SHADOW_DRIFT');
  }
  function healthy(){const d=Reflect.apply(diagnostic,binding,[]);safe();
    if(own(d,'unsafe')!==false||own(d,'closed')!==false||own(d,'active')!==false||own(d,'preparing')!==false)fail('BINDING_LIFECYCLE');}
  function restore(){
    if(restored)return;
    if(!installed){restored=true;return;}
    if(!same(Object.getOwnPropertyDescriptor(reference,'update'),shadow)){closure.push('RESTORE_CONFLICT');poison('RESTORE');return;}
    if(!Reflect.deleteProperty(reference,'update')){closure.push('RESTORE_FAILED');poison('RESTORE');return;}
    restored=true;if(!unsafe)reserved.delete(reference);
  }
  // Captures own data descriptors only. It snapshots the exact canonical scalar
  // fields before the ledger or native call. The shared sentinel is preserved,
  // never cloned/frozen or called; its native identity is a separate host gate.
  function snapshot(input){
    object(input);
    if(![Object.prototype,null].includes(Object.getPrototypeOf(input))||Reflect.ownKeys(input).length!==2)fail('UPDATE_SHAPE');
    for(const key of ['state','consumedAt']){const d=Object.getOwnPropertyDescriptor(input,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))fail('UPDATE_SHAPE');}
    if(own(input,'state')!=='consumed'||own(input,'consumedAt')!==sentinel)fail('UPDATE_INTENT');
    return Object.freeze({state:'consumed',consumedAt:sentinel});
  }
  async function hooked(...args){
    let owns=false;
    try{
      safe();if(this!==reference||busy||completed||args.length!==1)fail('UPDATE_ORDER');busy=true;owns=true;
      unchanged();const value=snapshot(args[0]);safe();healthy();
      const actualPath=Reflect.apply(path.get,reference,[]);safe();unchanged();
      if(typeof actualPath!=='string'||!/^sensitiveDownloadApprovals\/[A-Za-z0-9_-]{1,180}$/.test(actualPath))fail('APPROVAL_PATH');
      let dispatched=false;
      const pending=Reflect.apply(run,binding,[{kind:'JOURNEY',writes:[{kind:'update',path:actualPath,value,merge:false}],action:()=>{
        safe();unchanged();if(dispatched)fail('DUPLICATE_DISPATCH');dispatched=true;
        return Reflect.apply(update.value,reference,[value]);
      }}]);
      if(!pending||types.isProxy(pending)||!types.isPromise(pending)||Object.getPrototypeOf(pending)!==Promise.prototype||Object.hasOwn(pending,'constructor'))fail('BINDING_PROMISE');
      const result=await Reflect.apply(then,pending,[v=>v]);
      safe();unchanged();healthy();if(!dispatched)fail('MISSING_DISPATCH');
      if(Reflect.apply(path.get,reference,[])!==actualPath)fail('RETURNED_PATH_DRIFT');
      safe();unchanged();busy=false;closed=true;restore();if(unsafe)throw denied();completed++;return result;
    }catch(error){poison('UPDATE');throw error;}
    finally{if(owns){busy=false;closed=true;restore();}}
  }
  const shadow={value:hooked,enumerable:false,writable:false,configurable:true};
  unchanged();if(Object.hasOwn(reference,'update')||!Object.isExtensible(reference))throw denied();
  reserved.add(reference);
  try{Object.defineProperty(reference,'update',shadow);installed=true;}
  catch(error){poison('INSTALL');closed=true;restore();throw error;}
  return Object.freeze({
    close(){if(closed)return;if(failed.has(reference)&&!unsafe)poison('PRIOR_GENERATION');if(busy){poison('CLOSE_DURING_UPDATE');throw denied();}closed=true;restore();if(unsafe)throw denied();},
    diagnostic:()=>Object.freeze({busy,closed,unsafe:unsafe||failed.has(reference),restored,completed,primary,closure:Object.freeze([...closure]),
      nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
      scope:'CANONICAL_APPROVAL_CONSUME_OBJECT_UPDATE_ONLY',
      missing:Object.freeze(['NATIVE_REFERENCE_METHOD_PATH_AND_SENTINEL_PROVENANCE','EXCLUSIVE_NATIVE_HOST_INSTALLATION',
        'NATIVE_TRANSPORT_RETRY_LATE_CALLBACK_AND_PROCESS_CLOSURE','REAL_BACKEND_AND_JOURNAL_DURABILITY'])})
  });
}
