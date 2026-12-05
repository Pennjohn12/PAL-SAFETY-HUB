// Inactive, owned-instance transaction boundary. No SDK imports or IO.
// The host must attest the exact native methods, virgin single-attempt instance,
// default-converter references and SDK-value snapshot port BEFORE installation.
// Those attestations are not supplied by this module or its synthetic tests.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
const NativePromise=Promise,promiseThen=Promise.prototype.then;
const valueContracts=new WeakMap();

// Shared hook/ledger contract, not native class attestation. The host supplies
// the exact retained constructor and singleton identities. Timestamp stores
// public scalar fields: an exact-prototype/field shape establishes mathematical
// value only, NOT unforgeable input origin, a receipt or cleanup authority.
export function createDocumentTransactionValueContract({Timestamp,serverTimestamp,deleteSentinel}) {
  const deny=()=>{throw Error('P6_TRANSACTION_VALUE_DENIED');};
  let unsafe=false,busy=false;
  const descriptors=new Map(),clones=new WeakMap();
  function bad(){unsafe=true;return deny();}
  function own(object,key){const d=Object.getOwnPropertyDescriptor(object,key);if(!d||!Object.hasOwn(d,'value'))return bad();return d.value;}
  function remember(object){
    if(!object||types.isProxy(object))return bad();
    if(descriptors.has(object))return;
    descriptors.set(object,{prototype:Object.getPrototypeOf(object),entries:Reflect.ownKeys(object).map(key=>[key,Object.getOwnPropertyDescriptor(object,key)])});
  }
  function chain(object){
    for(let n=0;object!==Object.prototype&&object!==Function.prototype&&object!==null;n++){
      if(n>8)return bad();remember(object);object=Object.getPrototypeOf(object);
    }
  }
  if(typeof Timestamp!=='function'||types.isProxy(Timestamp))return bad();
  const timestampPrototype=own(Timestamp,'prototype');
  if(!timestampPrototype||types.isProxy(timestampPrototype)||own(timestampPrototype,'constructor')!==Timestamp)return bad();
  chain(Timestamp);chain(timestampPrototype);
  if(!serverTimestamp||!deleteSentinel||serverTimestamp===deleteSentinel)return bad();
  for(const sentinel of [serverTimestamp,deleteSentinel]){
    if(types.isProxy(sentinel)||Reflect.ownKeys(sentinel).length!==0)return bad();
    const prototype=Object.getPrototypeOf(sentinel);
    if(!prototype||prototype===Object.prototype||prototype===timestampPrototype)return bad();
    chain(sentinel);
  }
  if(Object.getPrototypeOf(serverTimestamp)===Object.getPrototypeOf(deleteSentinel))return bad();
  function check(){
    if(unsafe)return deny();
    for(const [object,saved]of descriptors){
      if(Object.getPrototypeOf(object)!==saved.prototype)return bad();
      const keys=Reflect.ownKeys(object);
      if(keys.length!==saved.entries.length||keys.some((key,i)=>key!==saved.entries[i][0]))return bad();
      for(const [key,expected]of saved.entries){
        const actual=Object.getOwnPropertyDescriptor(object,key);
        for(const field of ['value','get','set','writable','enumerable','configurable'])
          if(Object.hasOwn(actual,field)!==Object.hasOwn(expected,field)||actual[field]!==expected[field])return bad();
      }
    }
  }
  function time(value){
    if(!value||typeof value!=='object'||types.isProxy(value)||Object.getPrototypeOf(value)!==timestampPrototype)return null;
    const keys=Reflect.ownKeys(value);
    if(keys.length!==2||!keys.includes('_seconds')||!keys.includes('_nanoseconds'))return bad();
    const seconds=own(value,'_seconds'),nanoseconds=own(value,'_nanoseconds');
    if(!Number.isSafeInteger(seconds)||seconds< -62135596800||seconds>253402300799
      ||!Number.isInteger(nanoseconds)||nanoseconds<0||nanoseconds>999999999)return bad();
    return Object.freeze({seconds,nanoseconds});
  }
  function snapshotValue(input){
    check();if(busy)return bad();busy=true;let nodes=0,characters=0;const ancestors=new Set();
    function copy(value,depth=0){
      if(++nodes>8192||depth>32)return bad();
      if(value===null||typeof value==='boolean')return value;
      if(typeof value==='number'){if(!Number.isFinite(value))return bad();return value;}
      if(typeof value==='string'){characters+=value.length;if(value.length>32768||characters>524288)return bad();return value;}
      if(!value||typeof value!=='object'||types.isProxy(value))return bad();
      if(value===serverTimestamp||value===deleteSentinel)return value; // Never freeze/mutate SDK singleton.
      const parts=time(value);
      if(parts){
        const clone=Reflect.construct(Timestamp,[parts.seconds,parts.nanoseconds]);check();
        if(clone===value)return bad();const observed=time(clone);
        if(!observed||observed.seconds!==parts.seconds||observed.nanoseconds!==parts.nanoseconds)return bad();
        Object.freeze(clone);clones.set(clone,parts);return clone;
      }
      if(ancestors.has(value)||![Object.prototype,null,Array.prototype].includes(Object.getPrototypeOf(value)))return bad();
      ancestors.add(value);
      try{
        const isArray=Array.isArray(value),out=isArray?[]:Object.create(null),keys=Reflect.ownKeys(value);
        if(isArray&&keys.length!==value.length+1)return bad();
        for(const key of keys){
          if(typeof key!=='string')return bad();if(isArray&&key==='length')continue;
          const d=Object.getOwnPropertyDescriptor(value,key);
          if(!d.enumerable||!Object.hasOwn(d,'value'))return bad();
          Object.defineProperty(out,key,{value:copy(d.value,depth+1),enumerable:true,writable:false,configurable:false});
        }
        return Object.freeze(out);
      }finally{ancestors.delete(value);}
    }
    try{const result=copy(input);check();return result;}catch(error){unsafe=true;throw error;}finally{busy=false;}
  }
  const isAtom=value=>{check();return value===serverTimestamp||value===deleteSentinel||clones.has(value);};
  const contract=Object.freeze({snapshotValue,
    isTimestamp(value){check();return time(value)!==null;},
    readTimestamp(value){check();const result=clones.get(value)??time(value);if(!result)return bad();return result;},
    isServerTimestamp(value){check();return value===serverTimestamp;},
    isDelete(value){check();return value===deleteSentinel;},
    diagnostic:()=>Object.freeze({unsafe,nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
      scope:'EXACT_SUPPLIED_IDENTITIES_AND_MATHEMATICAL_TIMESTAMP_SNAPSHOTS_ONLY'})});
  valueContracts.set(contract,Object.freeze({check,isAtom,snapshotValue}));return contract;
}

export const TRANSACTION_SOURCE_PINS=Object.freeze({
  transaction:'2dc71b0d751c7fd34d010b1ba43de97034b2f2e889e4420406d1db69c7eed0f3',
  writeBatch:'c6334726bbc29afdb8c7649a272bbd9be6af96415f9c1ace97d5d935dd70f8fb'
});
export const TRANSACTION_VALUE_SOURCE_PINS=Object.freeze({
  timestamp:'a35eced6e8aa077c5ffb54083b1815dd6a71b9f15ba9eb7fa5770316966e7f42',
  fieldValue:'d4c79f4e605ff1d7068bceb1a1756454947151bcafcd39702a8cc81b73390212'
});
export function reviewTransactionValueSources({timestamp,fieldValue}) {
  for(const [key,bytes]of Object.entries({timestamp,fieldValue}))
    if(!Buffer.isBuffer(bytes)||createHash('sha256').update(bytes).digest('hex')!==TRANSACTION_VALUE_SOURCE_PINS[key])
      throw Error('P6_TRANSACTION_VALUE_SOURCE_DENIED');
  // Source-derived prerequisites, NOT native value admission. Exact prototype
  // alone does not establish Timestamp origin. Existing sentinel singletons are
  // mutable; freezing their shared objects would mutate the retained SDK.
  return Object.freeze({requiredKinds:Object.freeze(['Timestamp','ServerTimestampTransform','DeleteTransform']),
    timestampFields:Object.freeze(['_seconds','_nanoseconds']),
    needed:Object.freeze(['ATTESTED_NATIVE_TIMESTAMP_CONSTRUCTOR_AND_PRIVATE_SNAPSHOT_CLONES','EXACT_NATIVE_SENTINEL_IDENTITY',
      'SHARED_LEDGER_TIMESTAMP_AND_TRANSFORM_CLASSIFIERS','SDK_COMPATIBLE_IMMUTABLE_ARGUMENT_SNAPSHOTS']),
    nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
}
export function reviewTransactionHookSources({transaction,writeBatch}) {
  for(const [key,bytes]of Object.entries({transaction,writeBatch}))
    if(!Buffer.isBuffer(bytes)||createHash('sha256').update(bytes).digest('hex')!==TRANSACTION_SOURCE_PINS[key])
      throw Error('P6_TRANSACTION_SOURCE_DENIED');
  const source=transaction.toString('utf8').replace(/\r\n/g,'\n');
  const start='    async runTransactionOnce(updateFunction) {',end='    /**\n     * Given a function that performs a read operation';
  if(source.split(start).length!==2||source.split(end).length!==2)throw Error('P6_TRANSACTION_SOURCE_DENIED');
  return Object.freeze({runOnceSource:start+source.split(start)[1].split(end)[0],
    nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
}

// snapshotValue returns an OWNED SDK-compatible snapshot, used as BOTH native
// input and ledger intent. It must never invoke a converter. resolveReference
// must use the host's owned-reference/default-converter identity registry.
// Neither port may be inferred from readback or a caller's string path.
export function createDocumentTransactionHook({transaction,methods,binding,resolveReference,snapshotValue,admit,valueContract}) {
  const deny=()=>Error('P6_TRANSACTION_HOOK_DENIED');
  let phase='INSTALL',busy=false,used=false,unsafe=false,closed=false,writes=[],primary=null;
  let entry=null,callbackResult,resultSeen=false;
  let callbackCalls=0,commitCalls=0,nativeCommitCalls=0,rollbackCalls=0,closure=[];
  function fail(code){unsafe=true;primary??=code;throw deny();}
  function safe(){if(unsafe||closed)return fail('TERMINAL');}
  const values=valueContract===undefined?null:valueContracts.get(valueContract);
  if(valueContract!==undefined&&!values)return fail('VALUE_CONTRACT');
  if(values)snapshotValue=values.snapshotValue;
  function valuesHealthy(){
    try{values?.check();}catch(error){unsafe=true;primary??='VALUE_CONTRACT';throw error;}
    safe();
  }
  function own(object,key){
    if(!object||types.isProxy(object))return fail('PORT');
    const d=Object.getOwnPropertyDescriptor(object,key);
    if(!d||!Object.hasOwn(d,'value'))return fail('PORT');return d.value;
  }
  const original={};
  for(const key of ['create','set','update','delete','commit','rollback','runTransactionOnce']){
    original[key]=own(methods,key);if(typeof original[key]!=='function')return fail('PORT');
  }
  const runBinding=own(binding,'run');
  if(typeof runBinding!=='function'||[resolveReference,snapshotValue,admit].some(fn=>typeof fn!=='function')
    ||!transaction||types.isProxy(transaction)||!Object.isExtensible(transaction))return fail('PORT');
  busy=true;
  const admitted=admit(transaction,methods);safe();
  valuesHealthy();
  if(admitted!==true)return fail('INSTANCE_PROVENANCE');
  // Host ownership must be explicit. Never replace an existing own method, nor
  // silently mutate a native/global prototype or another transaction instance.
  for(const key of Object.keys(original))if(Object.hasOwn(transaction,key))return fail('INSTALL_COLLISION');
  busy=false;
  function immutableGraph(value){
    let nodes=0,characters=0;const ancestors=new Set();
    function visit(item,depth=0){
      if(++nodes>8192||depth>32)return fail('SNAPSHOT');
      if(item===null||typeof item==='boolean')return;
      if(typeof item==='number'&&Number.isFinite(item))return;
      if(typeof item==='string'&&item.length<=32768){characters+=item.length;if(characters>524288)return fail('SNAPSHOT');return;}
      if(values?.isAtom(item)){safe();return;}
      if(!item||typeof item!=='object'||types.isProxy(item)||!Object.isFrozen(item)||ancestors.has(item))return fail('SNAPSHOT');
      if(![Object.prototype,null,Array.prototype].includes(Object.getPrototypeOf(item)))return fail('SDK_VALUE_CLASSIFIER_UNQUALIFIED');
      ancestors.add(item);
      for(const key of Reflect.ownKeys(item)){
        if(typeof key!=='string')return fail('SNAPSHOT');
        const descriptor=Object.getOwnPropertyDescriptor(item,key);
        if(!Object.hasOwn(descriptor,'value'))return fail('SNAPSHOT');
        if(Array.isArray(item)&&key==='length')continue;
        if(!descriptor.enumerable)return fail('SNAPSHOT');visit(descriptor.value,depth+1);
      }
      if(Array.isArray(item)&&Reflect.ownKeys(item).length!==item.length+1)return fail('SNAPSHOT');
      ancestors.delete(item);
    }
    visit(value);
  }
  function write(kind,args,receiver){
    safe();if(receiver!==transaction||phase!=='CALLBACK'||busy||writes.length>=3)return fail('WRITE_ORDER');
    busy=true;
    try{
      if(!['create','set','update'].includes(kind)||args.length<2||args.length>3)return fail('WRITE_SHAPE');
      if(kind!=='set'&&args.length!==2)return fail('WRITE_SHAPE');
      let merge=false;
      if(args.length===3){
        const options=args[2];
        if(types.isProxy(options)||!options||Object.getPrototypeOf(options)!==Object.prototype
          ||Reflect.ownKeys(options).length!==1||own(options,'merge')!==true)return fail('WRITE_OPTIONS');
        merge=true;
      }
      const ref=resolveReference(args[0]);safe();
      if(!ref||types.isProxy(ref)||Object.getPrototypeOf(ref)!==Object.prototype
        ||Reflect.ownKeys(ref).length!==2||own(ref,'defaultConverter')!==true)return fail('REFERENCE');
      const path=own(ref,'path');
      if(typeof path!=='string'||!path||writes.some(row=>row.path===path))return fail('REFERENCE');
      const value=snapshotValue(args[1]);safe();
      valuesHealthy();
      // SDK sentinels/Timestamps need the host's reviewed classifier/snapshot.
      // Merely accepting a native-looking object here is not provenance.
      if(!value||types.isProxy(value)||!Object.isFrozen(value)
        ||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return fail('SNAPSHOT');
      immutableGraph(value);safe();
      const actual=[args[0],value,...(merge?[Object.freeze({merge:true})]:[])];
      const result=Reflect.apply(original[kind],transaction,actual);valuesHealthy();
      if(result!==transaction)return fail('WRITE_RETURN');
      writes.push(Object.freeze({kind,path,value,merge}));return result;
    }catch(error){unsafe=true;primary??='WRITE';throw error;}finally{busy=false;}
  }
  const wrappers={
    create(...args){return write('create',args,this);},
    set(...args){return write('set',args,this);},
    update(...args){return write('update',args,this);},
    // Physical deletion is outside this document-journey qualification.
    delete(){return fail('DELETE_UNSUPPORTED');},
    async commit(){
      safe();valuesHealthy();if(this!==transaction||phase!=='CALLBACK_DONE'||busy||++commitCalls!==1)return fail('COMMIT_ORDER');
      phase='COMMIT';busy=true;
      try{
        // The existing binding distinguishes a fresh witnessed zero-write RPC
        // from native no-read/no-write commit (which returns without any RPC).
        // Null/no receipt alone never establishes replay or ownership credit.
        const result=await Reflect.apply(runBinding,binding,[{kind:writes.length?'JOURNEY':'EMPTY_COMMIT',writes:Object.freeze([...writes]),
          action:()=>{valuesHealthy();if(phase!=='COMMIT'||++nativeCommitCalls!==1)return fail('NATIVE_COMMIT_ORDER');
            return Reflect.apply(original.commit,transaction,[]);}}]);
        valuesHealthy();if(nativeCommitCalls!==1)return fail('MISSING_NATIVE_COMMIT');phase='COMMITTED';return result;
      }catch(error){unsafe=true;phase='FAILED';primary??='COMMIT';throw error;}finally{busy=false;}
    },
    async rollback(){
      if(this!==transaction||phase!=='FAILED'||++rollbackCalls!==1)return fail('ROLLBACK_ORDER');
      // Retained SDK rollback resolves BEFORE its request settles. Preserve the
      // primary error but explicitly retain uncertainty, even when it resolves.
      closure.push('ROLLBACK_TRANSPORT_UNQUALIFIED');
      try{values?.check();}catch{closure.push('ROLLBACK_VALUE_CONTRACT_DENIED');return undefined;}
      let result;
      try{result=await Reflect.apply(original.rollback,transaction,[]);}
      catch{closure.push('ROLLBACK_REJECTED');return undefined;}
      try{values?.check();}catch{closure.push('ROLLBACK_VALUE_CONTRACT_DENIED');return undefined;}
      return result;
    },
    runTransactionOnce(){return fail('DIRECT_RUN_UNSUPPORTED');}
  };
  for(const [key,value]of Object.entries(wrappers))Object.defineProperty(transaction,key,{value,configurable:false,writable:false});
  phase='READY';
  // Public host entry: native runTransactionOnce is ALREADY on the stack when
  // its callback receives the virgin transaction. Install the instance hook,
  // then call capture, NOT run. Native initialization/validation/reset remains
  // native-owned; after the public run resolves, settle validates its result.
  function capture(callback,actual){
    try{
      safe();if(used||busy||phase!=='READY'||typeof callback!=='function'||actual!==transaction)return fail('ATTEMPT_ORDER');
      used=true;entry??='CAPTURE';phase='CALLBACK';valuesHealthy();
      if(++callbackCalls!==1)return fail('CALLBACK_ORDER');
      const promise=Reflect.apply(callback,undefined,[actual]);
      if(!promise||types.isProxy(promise)||Object.getPrototypeOf(promise)!==NativePromise.prototype
        ||Object.hasOwn(promise,'constructor'))return fail('CALLBACK_PROMISE');
      // Do not invoke user-overridable .then/.catch: that could fabricate
      // settlement while the genuine callback Promise is still pending.
      return Reflect.apply(promiseThen,promise,[value=>{
        try{valuesHealthy();if(phase!=='CALLBACK'||busy)return fail('CALLBACK_SETTLEMENT');
          callbackResult=value;resultSeen=true;phase='CALLBACK_DONE';return value;}
        catch(error){unsafe=true;phase='FAILED';primary??='CALLBACK';throw error;}
      },error=>{unsafe=true;phase='FAILED';primary??='CALLBACK';throw error;}]);
    }catch(error){unsafe=true;phase='FAILED';primary??='CALLBACK';throw error;}
  }
  function settle(result){
    valuesHealthy();
    if(phase!=='COMMITTED'||commitCalls!==1||nativeCommitCalls!==1||callbackCalls!==1
      ||!resultSeen||!Object.is(result,callbackResult))return fail('MISSING_COMMIT_OR_RESULT');
    phase='DONE';return result;
  }
  return Object.freeze({
    capture,settle,
    async run(callback){
      safe();if(used||entry!==null||busy||phase!=='READY'||typeof callback!=='function')return fail('ATTEMPT_ORDER');
      entry='RUN';
      try{
        valuesHealthy();
        const result=await Reflect.apply(original.runTransactionOnce,transaction,[actual=>capture(callback,actual)]);
        return settle(result);
      }catch(error){unsafe=true;primary??='CALLBACK';throw error;}
    },
    close(){closed=true;if(!['READY','DONE'].includes(phase)){unsafe=true;closure.push('CLOSE_UNSETTLED');}},
    diagnostic:()=>Object.freeze({phase,used,entry,unsafe,closed,callbackCalls,commitCalls,nativeCommitCalls,rollbackCalls,writes:writes.length,primary,valueContractPrepared:values!==null,
      closure:Object.freeze([...closure]),nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
      missing:Object.freeze(['OWNED_VIRGIN_NATIVE_INSTANCE_AND_METHOD_INSTALLATION','DEFAULT_CONVERTER_AND_SDK_SNAPSHOT_PROVENANCE',
        ...(values?['ATTESTED_NATIVE_SDK_CLASS_AND_SINGLETON_BINDING']:['SDK_TIMESTAMP_AND_SENTINEL_GRAPH_CLASSIFIERS']),
        'EXCLUSIVE_NATIVE_WITNESS_JOURNAL_AND_TRANSPORT_RETRY_CONTAINMENT','ASYNC_ROLLBACK_TRANSPORT_CLOSURE','ISOLATED_NATIVE_BACKEND_AND_SHUTDOWN'])})
  });
}
