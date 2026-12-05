// INACTIVE host assembly. No SDK loading, client construction, IO or activation.
// The enclosing approved host must establish one verified loader/cache identity
// and exclusive client/transport ownership BEFORE supplying these exports.
// Matching supplied identities is consistency checking, never native attestation.
import {types} from 'node:util';
import {createHash} from 'node:crypto';
import {installDocumentFlowFirestoreFactories,DOCUMENT_FACTORY_SOURCE_PINS} from './package6-document-flow-runtime-firestore-factory-source.mjs';
import {installDocumentFlowFirestoreEntry} from './package6-document-flow-runtime-firestore-entry-source.mjs';
import {createDocumentTransactionValueContract,TRANSACTION_SOURCE_PINS,TRANSACTION_VALUE_SOURCE_PINS} from './package6-document-flow-runtime-transaction-hook-source.mjs';
const reserved=new WeakSet(),failed=new WeakSet();
const flags=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
export const DOCUMENT_FIRESTORE_HOST_SOURCE_PINS=Object.freeze({
  'index.js':DOCUMENT_FACTORY_SOURCE_PINS.firestore,
  'reference/collection-reference.js':'1ab67e3689100c8eea74207461f2c9cabd5e0721aa59342d4b017c1411954380',
  'reference/document-reference.js':'dcd24d93593bede17c163fd5523d9b51475db2503e682dc40cdb084344f7a9d1',
  'reference/query.js':DOCUMENT_FACTORY_SOURCE_PINS.query,
  'reference/query-snapshot.js':DOCUMENT_FACTORY_SOURCE_PINS.querySnapshot,
  'document.js':DOCUMENT_FACTORY_SOURCE_PINS.document,
  'reference/query-options.js':DOCUMENT_FACTORY_SOURCE_PINS.queryOptions,
  'reference/field-filter-internal.js':DOCUMENT_FACTORY_SOURCE_PINS.fieldFilter,
  'path.js':DOCUMENT_FACTORY_SOURCE_PINS.path,
  'types.js':'f72a49ad8e2ccd0985879c2fd7a2f8f3db1c306498131fb3b741f3e12843425f',
  'transaction.js':TRANSACTION_SOURCE_PINS.transaction,'write-batch.js':TRANSACTION_SOURCE_PINS.writeBatch,
  'timestamp.js':TRANSACTION_VALUE_SOURCE_PINS.timestamp,'field-value.js':TRANSACTION_VALUE_SOURCE_PINS.fieldValue,
  'serializer.js':'7e5adf8749c5ccf64a6a86a73e3a695dcc4bacaac4607a34073085f3d2ecd980'
});
const denied=()=>Error('P6_DOCUMENT_FIRESTORE_HOST_DENIED');
function object(v){if(!v||!['object','function'].includes(typeof v)||types.isProxy(v))throw denied();return v;}
function own(v,k){object(v);const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
const same=(a,b)=>!!a&&!!b&&['value','get','set','writable','enumerable','configurable'].every(k=>a[k]===b[k]&&Object.hasOwn(a,k)===Object.hasOwn(b,k));
// Text-only check. A valid source hash does NOT prove these are its loaded exports.
export function reviewDocumentFirestoreHostSources(sources){
  object(sources);if(Reflect.ownKeys(sources).length!==Object.keys(DOCUMENT_FIRESTORE_HOST_SOURCE_PINS).length)throw denied();
  for(const [name,pin]of Object.entries(DOCUMENT_FIRESTORE_HOST_SOURCE_PINS)){
    const bytes=own(sources,name);if(!Buffer.isBuffer(bytes)||createHash('sha256').update(bytes).digest('hex')!==pin)throw denied();
  }
  return Object.freeze({...flags,sourceReviewed:true});
}

// Two phases: derive ONE value contract, let the existing ledger use it, then
// install with that ledger's SAME binding/witness/journal. No new ledger or seed.
export function prepareDocumentFlowFirestoreHost({db,modules,qualificationMaxAttempts}){
  object(db);object(modules);
  if(qualificationMaxAttempts!==1||reserved.has(db)||failed.has(db))throw denied();
  reserved.add(db);
  let phase='PREPARING',primary=null,closed=false,busy=false,factory,entry,binding,batchShadow,batchDescriptor;
  let batchRestored=false,allocated=0,claimed=0;
  const closure=[],snapshots=new Map(),batches=new WeakMap(),transactions=new WeakSet(),transactionStates=[];
  function poison(code){failed.add(db);primary??=code;}
  function fail(code){poison(code);throw denied();}
  function remember(target){
    object(target);if(snapshots.has(target))return;
    snapshots.set(target,{prototype:Object.getPrototypeOf(target),entries:Reflect.ownKeys(target).map(k=>[k,Object.getOwnPropertyDescriptor(target,k)])});
  }
  function chain(target){for(let n=0;target!==null&&target!==Object.prototype&&target!==Function.prototype;n++){
    if(n>8)fail('PROTOTYPE_DEPTH');remember(target);target=Object.getPrototypeOf(target);
  }}
  function invariant(){
    if(closed||failed.has(db))fail('TERMINAL');
    for(const [target,saved]of snapshots){const keys=Reflect.ownKeys(target);
      if(Object.getPrototypeOf(target)!==saved.prototype||keys.length!==saved.entries.length
        ||saved.entries.some(([key,d],i)=>keys[i]!==key||!same(Object.getOwnPropertyDescriptor(target,key),d)))fail('EXPORT_OR_METHOD_DRIFT');
    }
    if(Object.getPrototypeOf(db)!==prototypes.Firestore||scope.some(([k,d])=>!same(Object.getOwnPropertyDescriptor(db,k),d)))fail('DATABASE_DRIFT');
    if(batchShadow&&!same(Object.getOwnPropertyDescriptor(db,'batch'),batchShadow))fail('BATCH_SHADOW_DRIFT');
    if(entry?.diagnostic().unsafe||factory?.diagnostic().unsafe)fail('COMPONENT_UNSAFE');
    for(const state of transactionStates)for(const [target,key,descriptor]of state){
      if(!same(Object.getOwnPropertyDescriptor(target,key),descriptor))fail('TRANSACTION_OWNERSHIP_DRIFT');
    }
  }
  let prototypes,scope,valueContract,defaultConverter,serverTimestamp,deleteSentinel,methods,originalBatch;
  const classes={};
  try{
    // These map keys identify required retained files, not proof of their origin.
    const names=Object.keys(DOCUMENT_FIRESTORE_HOST_SOURCE_PINS);
    if(Reflect.ownKeys(modules).length!==names.length)fail('MODULE_SET');remember(modules);
    for(const name of names)remember(own(modules,name));
    const publicRoot=own(modules,'index.js');
    const exportsByModule={CollectionReference:'reference/collection-reference.js',DocumentReference:'reference/document-reference.js',
      Query:'reference/query.js',QuerySnapshot:'reference/query-snapshot.js',DocumentSnapshot:'document.js',QueryDocumentSnapshot:'document.js',
      FieldPath:'path.js',FieldValue:'field-value.js',Timestamp:'timestamp.js',Transaction:'transaction.js',WriteBatch:'write-batch.js'};
    classes.Firestore=own(publicRoot,'Firestore');
    if(publicRoot!==classes.Firestore)fail('COMMONJS_EXPORT_ROOT');
    for(const [name,moduleName]of Object.entries(exportsByModule)){
      const d=Object.getOwnPropertyDescriptor(publicRoot,name),expected=own(own(modules,moduleName),name);
      // The retained CommonJS footer replaces module.exports with Firestore and
      // Object.assign copies the earlier forwarding getters as DATA properties.
      // Require the final constructor/export identity and exact descriptor flags.
      if(!d||!Object.hasOwn(d,'value')||d.enumerable!==true||d.configurable!==true||d.writable!==true
        ||Object.hasOwn(d,'get')||Object.hasOwn(d,'set'))fail('PUBLIC_EXPORT');
      const value=d.value;if(value!==expected)fail('MIXED_EXPORT_IDENTITY');classes[name]=value;
    }
    for(const [name,moduleName]of Object.entries({QueryOptions:'reference/query-options.js',ResourcePath:'path.js',QualifiedResourcePath:'path.js',
      FieldFilterInternal:'reference/field-filter-internal.js',Serializer:'serializer.js'}))classes[name]=own(own(modules,moduleName),name);
    prototypes=Object.fromEntries(Object.entries(classes).map(([name,ctor])=>{
      if(typeof ctor!=='function'||types.isProxy(ctor))fail('CLASS');const proto=object(own(ctor,'prototype'));
      if(own(proto,'constructor')!==ctor)fail('CLASS');chain(ctor);chain(proto);return[name,proto];
    }));
    scope=['_projectId','_databaseId'].map(k=>{own(db,k);return[k,Object.getOwnPropertyDescriptor(db,k)];});
    if(own(db,'_projectId')!=='pal-safety-hub-staging'||![undefined,'(default)'].includes(own(db,'_databaseId'))
      ||Object.getPrototypeOf(db)!==prototypes.Firestore||Object.hasOwn(db,'batch')||Object.hasOwn(db,'runTransaction')
      ||Object.hasOwn(db,'doc')||Object.hasOwn(db,'collection')||!Object.isExtensible(db))fail('DATABASE_SCOPE_OR_COLLISION');
    const defaultFactory=own(own(modules,'types.js'),'defaultConverter');
    if(typeof defaultFactory!=='function'||types.isProxy(defaultFactory))fail('CONVERTER_FACTORY');
    invariant();defaultConverter=Reflect.apply(defaultFactory,own(modules,'types.js'),[]);invariant();remember(defaultConverter);
    const valueMethod=name=>{const fn=own(classes.FieldValue,name);if(typeof fn!=='function'||types.isProxy(fn))fail('SENTINEL_FACTORY');
      invariant();const value=Reflect.apply(fn,classes.FieldValue,[]);invariant();return value;};
    serverTimestamp=valueMethod('serverTimestamp');deleteSentinel=valueMethod('delete');
    valueContract=createDocumentTransactionValueContract({Timestamp:classes.Timestamp,serverTimestamp,deleteSentinel});
    if(typeof valueContract?.snapshotValue!=='function')fail('VALUE_CONTRACT');
    methods=Object.freeze(Object.fromEntries(['create','set','update','delete','commit','rollback','runTransactionOnce'].map(k=>[k,own(prototypes.Transaction,k)])));
    for(const fn of Object.values(methods))if(typeof fn!=='function'||types.isProxy(fn))fail('TRANSACTION_METHOD');
    batchDescriptor=Object.getOwnPropertyDescriptor(prototypes.Firestore,'batch');originalBatch=batchDescriptor?.value;
    if(typeof originalBatch!=='function'||types.isProxy(originalBatch)||typeof own(prototypes.Firestore,'runTransaction')!=='function')fail('PUBLIC_METHOD');
    invariant();phase='PREPARED';
  }catch(error){poison('PREPARATION');throw error;}
  function pristineBatch(batch){
    object(batch);const serializer=own(batch,'_serializer'),ops=own(batch,'_ops');
    if(Object.getPrototypeOf(batch)!==prototypes.WriteBatch||own(batch,'_firestore')!==db||own(batch,'_committed')!==false
      ||Object.getPrototypeOf(serializer)!==prototypes.Serializer||own(serializer,'firestore')!==db
      ||!Array.isArray(ops)||types.isProxy(ops)||Object.getPrototypeOf(ops)!==Array.prototype||Reflect.ownKeys(ops).length!==1||own(ops,'length')!==0)fail('BATCH_NOT_PRISTINE');
    return {serializer,ops};
  }
  function captureBatch(...args){
    invariant();if(phase!=='INSTALLED'||this!==db||args.length||busy)fail('BATCH_ORDER');busy=true;
    try{
      const generation=entry.diagnostic();if(generation.unsafe||generation.closed)fail('ENTRY_UNSAFE');
      const batch=Reflect.apply(originalBatch,db,[]);invariant();if(batches.has(batch))fail('REUSED_BATCH');
      const state=pristineBatch(batch);allocated++;
      batches.set(batch,{...state,transactionEntry:generation.active?generation.completed:null,claimed:false});return batch;
    }catch(error){poison('BATCH_ALLOCATION');throw error;}finally{busy=false;}
  }
  function optionsFor(actualTx){
    invariant();if(phase!=='INSTALLED'||busy||transactions.has(actualTx))fail('TRANSACTION_ORDER');
    object(actualTx);if(Object.getPrototypeOf(actualTx)!==prototypes.Transaction||own(actualTx,'_firestore')!==db
      ||own(actualTx,'_maxAttempts')!==1||own(actualTx,'_readOnlyReadTime')!==undefined
      ||own(actualTx,'_transactionIdPromise')!==undefined||own(actualTx,'_prevTransactionId')!==undefined)fail('TRANSACTION_NOT_FRESH');
    const batch=own(actualTx,'_writeBatch'),observed=batches.get(batch),state=pristineBatch(batch),e=entry.diagnostic();
    if(!e.active||e.unsafe||!observed||observed.claimed||observed.transactionEntry!==e.completed
      ||state.ops!==observed.ops||state.serializer!==observed.serializer)fail('UNOBSERVED_TRANSACTION_BATCH');
    // Native reads/commit may change transaction IDs and batch committed state.
    // The owners, attempt limit, serializer and operation-array identity do not.
    const stable=[];
    for(const [target,keys]of [[actualTx,['_firestore','_writeBatch','_maxAttempts','_readOnlyReadTime']],
      [batch,['_firestore','_serializer','_ops']]])for(const key of keys)stable.push([target,key,Object.getOwnPropertyDescriptor(target,key)]);
    transactionStates.push(stable);remember(state.serializer);
    transactions.add(actualTx);observed.claimed=true;claimed++;
    return Object.freeze({methods,binding:guardedBinding,valueContract,resolveReference:ref=>{invariant();const value=factory.resolveReference(ref);invariant();return value;},
      admit(tx,captured){invariant();return tx===actualTx&&captured===methods&&Object.getPrototypeOf(tx)===prototypes.Transaction
        &&own(tx,'_firestore')===db&&own(tx,'_writeBatch')===batch&&own(tx,'_maxAttempts')===1
        &&own(batch,'_serializer')===observed.serializer&&own(batch,'_ops')===observed.ops&&own(batch,'_committed')===false;}});
  }
  let guardedBinding;
  function restoreBatch(){
    if(!batchShadow||batchRestored)return;
    if(!same(Object.getOwnPropertyDescriptor(db,'batch'),batchShadow)){closure.push('BATCH_RESTORE_CONFLICT');poison('RESTORE');return;}
    if(!Reflect.deleteProperty(db,'batch')){closure.push('BATCH_RESTORE_FAILED');poison('RESTORE');return;}batchRestored=true;batchShadow=null;
  }
  function close(){
    if(closed)return;
    if(busy||entry?.diagnostic().active||factory?.diagnostic().pending){poison('CLOSE_PENDING');throw denied();}
    if(entry)try{entry.close();}catch{closure.push('ENTRY_CLOSE');poison('CLOSURE');}
    if(factory)try{factory.close();}catch{closure.push('FACTORY_CLOSE');poison('CLOSURE');}
    restoreBatch();closed=true;phase='CLOSED';if(failed.has(db))throw denied();
  }
  return Object.freeze({valueContract,
    install(input){
      invariant();if(phase!=='PREPARED'||busy)fail('INSTALL_ORDER');busy=true;
      try{
        binding=own(input,'binding');remember(binding);const run=own(binding,'run'),diagnostic=own(binding,'diagnostic'),bindingClose=own(binding,'close');
        if([run,diagnostic,bindingClose].some(fn=>typeof fn!=='function'||types.isProxy(fn)))fail('BINDING');
        // Delegation preserves the SAME binding. Health is checked again after
        // each diagnostic callback and immediately before original dispatch.
        guardedBinding=Object.freeze({run(request){invariant();const action=own(request,'action');
          return Reflect.apply(run,binding,[{kind:own(request,'kind'),writes:own(request,'writes'),action:()=>{invariant();return Reflect.apply(action,undefined,[]);}}]);},
          diagnostic(){invariant();const value=Reflect.apply(diagnostic,binding,[]);invariant();return value;},
          close(){return Reflect.apply(bindingClose,binding,[]);}});
        const c=prototypes;
        factory=installDocumentFlowFirestoreFactories({db,binding:guardedBinding,contract:{firestorePrototype:c.Firestore,collectionPrototype:c.CollectionReference,
          referencePrototype:c.DocumentReference,queryPrototype:c.Query,querySnapshotPrototype:c.QuerySnapshot,documentSnapshotPrototype:c.DocumentSnapshot,
          queryDocumentSnapshotPrototype:c.QueryDocumentSnapshot,queryOptionsPrototype:c.QueryOptions,resourcePathPrototype:c.ResourcePath,
          qualifiedResourcePathPrototype:c.QualifiedResourcePath,fieldPathPrototype:c.FieldPath,fieldFilterPrototype:c.FieldFilterInternal,defaultConverter,serverTimestamp}});
        entry=installDocumentFlowFirestoreEntry({db,qualificationMaxAttempts:1,contract:{firestorePrototype:c.Firestore,runTransaction:own(c.Firestore,'runTransaction'),optionsFor}});
        batchShadow={value:captureBatch,writable:false,enumerable:false,configurable:true};Object.defineProperty(db,'batch',batchShadow);
        phase='INSTALLED';invariant();return Object.freeze({factory,entry,valueContract,close});
      }catch(error){poison('INSTALLATION');busy=false;try{close();}catch{}throw error;}finally{busy=false;}
    },close,
    diagnostic:()=>Object.freeze({...flags,phase,unsafe:failed.has(db),closed,primary,closure:Object.freeze([...closure]),allocatedBatches:allocated,claimedTransactions:claimed,
      batchRestored,entryRestored:entry?.diagnostic().restored??false,terminalFactoryGuardsRetained:!!factory,
      prerequisites:Object.freeze(['SAME_VERIFIED_RETAINED_LOADER_CACHE_AND_EXPORT_PROVENANCE','EXCLUSIVE_OWNED_CLIENT_AND_PROCESS',
        'SHARED_VALUE_CONTRACT_LEDGER_WITNESS_AND_DURABLE_JOURNAL','TRANSPORT_RETRY_ROLLBACK_DRAIN_AND_SHUTDOWN','ISOLATED_BACKEND_AND_APPROVED_RUNTIME_SCOPE'])})
  });
}
