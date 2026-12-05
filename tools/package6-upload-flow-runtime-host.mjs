// INACTIVE host construction source. Import creates no SDK/client/IO/process.
// Invocation with real ports is NOT approved by local/model preparation. Future
// entry MUST validate tool/source/dependency pins and install independent network
// guards BEFORE obtaining SDK exports or invoking this factory. Not a sandbox.
import {createUploadFlowFixtureAssembly} from './package6-upload-flow-runtime-entry.mjs';
import {createUploadFlowFixtureDriver} from './package6-upload-flow-runtime-driver.mjs';
import {applyUploadFlowHostFirestoreSettings,requireUploadFlowHostScope} from './package6-upload-flow-runtime-host-scope.mjs';
const fail=()=>{throw Error('P6_UPLOAD_HOST_BINDINGS_DENIED');};
const own=(object,key)=>{const d=Object.getOwnPropertyDescriptor(object??{},key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return d.value;};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(key=>[key,own(value,key)]));
}
function inherited(object,key){
  for(let prototype=Object.getPrototypeOf(object),depth=0;prototype&&depth<8;prototype=Object.getPrototypeOf(prototype),depth++){
    const d=Object.getOwnPropertyDescriptor(prototype,key);if(d){if(!Object.hasOwn(d,'value'))return fail();return d.value;}
  }
  return fail();
}
export async function createUploadFlowFixtureHost(options){
  let stage='INPUT',app=null,db=null,assembly=null,driver=null,primaryPhase=null,closePromise=null,runAttempted=false,runStage='NOT_RUN',runPrimary=null;
  let apps,firestore,storage;const closures=[];
  const note=value=>{if(!closures.includes(value))closures.push(value);};
  // Only resources returned by THIS invocation are terminated/deleted. No data
  // cleanup here, even on failure. The driver owns exact validated data cleanup.
  function close(){
    if(closePromise)return closePromise;
    let resolve,reject;closePromise=new Promise((yes,no)=>{resolve=yes;reject=no;});
    // Revoke admission NOW, not in a later microtask that could admit a new write.
    // Publish the one shared close promise first to contain synchronous reentry.
    if(driver)try{driver.close();}catch{note('DRIVER_CLOSE');}
    else if(assembly)try{assembly.close();}catch{note('ASSEMBLY_CLOSE');}
    Promise.resolve().then(async()=>{
      if(db)try{await db.terminate();}catch{note('DB_TERMINATE');}
      if(app)try{await apps.deleteApp(app);if(apps.getApps().includes(app))note('APP_REMAINS');}catch{note('APP_DELETE');}
      if(closures.length)throw Error('P6_UPLOAD_HOST_CLOSE_FAILED|'+closures.join('|'));
      return Object.freeze({ownedClientCloseReturned:true,ownedAppAbsent:app!==null,
        independentShutdownVerified:false,transportVerified:false,nativeQualified:false});
    }).then(resolve,reject);
    return closePromise;
  }
  async function run(){
    if(runAttempted||closePromise)return fail();runAttempted=true;
    try{
      runStage='INITIAL';if(driver.diagnostic().stage!=='READY')return fail();
      runStage='SEED_CREATE';await driver.seedAndCreate();
      runStage='FINALIZE';if((await driver.finalize()).status!=='quarantined')return fail();
      const finalWrites=driver.diagnostic().assembly.documentWrites;
      runStage='FINALIZE_REPLAY';if((await driver.finalize()).status!=='quarantined'||driver.diagnostic().assembly.documentWrites!==finalWrites)return fail();
      runStage='SCAN';if((await driver.recordCleanScan()).status!=='clean')return fail();
      const scanWrites=driver.diagnostic().assembly.documentWrites;
      runStage='SCAN_REPLAY';if((await driver.recordCleanScan()).status!=='duplicate'||driver.diagnostic().assembly.documentWrites!==scanWrites)return fail();
      runStage='PREVIEW';if((await driver.preview()).contentAndVersionsMatch!==true)return fail();
      runStage='CLEANUP';const result=await driver.cleanup();
      if(result.fixtureRecordsAbsent!==true||result.fixtureObjectVersionsAbsent!==true||!driver.diagnostic().assembly.cleanupComplete)return fail();
      runStage='CLEANUP_RETURNED';
    }catch{runPrimary=runStage;}
    // Failure never initiates data cleanup/retry; it only closes owned clients.
    // A failed/partial operation leaves its journal and unresolved data intact.
    try{await close();}catch{}
    if(!runPrimary)try{
      // Consumed streams/observers may report errors DURING either native close
      // await. Re-read retained diagnostics after those awaits, never invoke an
      // intentionally closed binding's assertHealthy or infer transport proof.
      const final=driver.diagnostic(),store=final.storage,record=final.assembly;
      if(store.unsafe)note('STORAGE_RETAINED_UNSAFE');
      if(!store.closed||store.pending||store.openStreams)note('STORAGE_RETAINED_OPEN');
      if(final.unsafe||!final.closed||final.busy||record.unsafe||!record.closed||record.busy||record.readers||record.transactionReaders
        ||!record.cleanupComplete||record.failures.length||record.objects.unsafe||record.objects.busy||!record.objects.closed
        ||record.retained.readbacks.some(row=>row.unsafe||row.pending||row.closureFailure||!row.closed)
        ||record.retained.deletions.some(row=>row.unsafe||row.pending||!row.closed)
        ||!record.journal.closed||record.journal.unsafe)note('ASSEMBLY_RETAINED_UNSAFE');
    }catch{note('FINAL_HEALTH_UNCERTAIN');}
    if(runPrimary||closures.length)throw Error('P6_UPLOAD_HOST_RUN_PRIMARY_'+(runPrimary??'NONE')+'|CLOSURE_'+(closures.length?closures.join('_'):'RETURNED'));
    runStage='RETURNED';return Object.freeze({sequenceReturned:true,finalization:'quarantined',scan:'clean_not_release',
      finalizerReplayAddedWrites:false,scannerReplayAddedWrites:false,fixtureRecordsAbsent:true,fixtureObjectVersionsAbsent:true,
      nativeQualified:false,executionReady:false,independentShutdownVerified:false,transportVerified:false});
  }
  try{
    const {sdk,syntheticCredential,owner,nowMillis,env,io,methods}=exact(options,['sdk','syntheticCredential','owner','nowMillis','env','io','methods']);
    const modules=exact(sdk,['apps','firestore','storage','FileType','StorageType','HttpsError']);
    apps=exact(modules.apps,['getApps','initializeApp','deleteApp']);
    firestore=exact(modules.firestore,['getFirestore','Firestore','Timestamp','FieldValue']);
    storage=exact(modules.storage,['getStorage']);
    if(!Object.values({...apps,...firestore,...storage,FileType:modules.FileType,StorageType:modules.StorageType,HttpsError:modules.HttpsError}).every(v=>typeof v==='function')
      ||!syntheticCredential||typeof owner!=='string'||!/^p6upload-[a-f0-9]{32}$/.test(owner)||!Number.isSafeInteger(nowMillis)
      ||nowMillis<0||nowMillis>253402300739000)return fail();
    requireUploadFlowHostScope(env); // Before ANY SDK function, not after construction.
    if(apps.getApps().length!==0)return fail();
    stage='APP';app=apps.initializeApp({projectId:'pal-safety-hub-staging',storageBucket:'pal-p6-synthetic-upload-source',credential:syntheticCredential},'pal-p6-upload-flow-'+owner);
    const initialOptions=own(app,'options_');
    if(own(initialOptions,'projectId')!=='pal-safety-hub-staging'||own(initialOptions,'storageBucket')!=='pal-p6-synthetic-upload-source'
      ||own(initialOptions,'credential')!==syntheticCredential)return fail();
    requireUploadFlowHostScope(env);
    stage='FIRESTORE';db=firestore.getFirestore(app);
    applyUploadFlowHostFirestoreSettings({db,FirestoreType:firestore.Firestore,env});
    stage='ASSEMBLY';const {Timestamp,FieldValue}=firestore;
    if(typeof Timestamp.fromProto!=='function')return fail();
    assembly=createUploadFlowFixtureAssembly({owner,nowMillis,Timestamp,db,env,io,fromProto:value=>Timestamp.fromProto(value),
      isServerTimestamp:value=>value instanceof FieldValue&&value.isEqual(FieldValue.serverTimestamp()),
      isIncrement:value=>value instanceof FieldValue&&value.isEqual(FieldValue.increment(1)),
      isDelete:value=>value instanceof FieldValue&&value.isEqual(FieldValue.delete())});
    requireUploadFlowHostScope(env);
    stage='STORAGE';const provider=storage.getStorage(app);
    requireUploadFlowHostScope(env);
    // Owned fresh client only. This does NOT change global SDK retry policy.
    const appOptions=own(app,'options_'),client=own(provider,'storageClient');
    if(own(provider,'appInternal')!==app||own(appOptions,'projectId')!=='pal-safety-hub-staging'
      ||own(appOptions,'storageBucket')!=='pal-p6-synthetic-upload-source'||Object.getPrototypeOf(client)!==modules.StorageType.prototype
      ||own(client,'projectId')!=='pal-safety-hub-staging')return fail();
    for(const [object,key,expected]of [[provider,'bucket',own(methods,'providerBucket')],[client,'bucket',own(methods,'storageBucket')],
      [client,'request',own(methods,'storageRequest')]])if(typeof expected!=='function'||Object.hasOwn(object,key)||inherited(object,key)!==expected)return fail();
    const retry=own(client,'retryOptions'),descriptor=Object.getOwnPropertyDescriptor(retry,'autoRetry');
    if(!descriptor||!Object.hasOwn(descriptor,'value')||!descriptor.writable)return fail();
    Object.defineProperty(retry,'autoRetry',{...descriptor,value:false});
    stage='DRIVER';driver=createUploadFlowFixtureDriver({assembly,FirestoreType:firestore.Firestore,Timestamp,FieldValue,HttpsError:modules.HttpsError,
      app,provider,FileType:modules.FileType,StorageType:modules.StorageType,methods});
    stage='READY';
    return Object.freeze({driver,run,close,
      diagnostic:()=>Object.freeze({stage,primaryPhase,closures:Object.freeze([...closures]),closing:closePromise!==null,
        runAttempted,runStage,runPrimary,
        nativeQualified:false,executionReady:false,independentShutdownVerified:false,transportVerified:false})});
  }catch(error){
    if(stage==='ASSEMBLY'&&!assembly){
      // Construction can open a journal and then throw before returning its
      // assembly handle. Preserve ONLY its source-defined close codes; do not
      // misreport successful outer DB/app close as closure of that lost handle.
      let message;try{const d=Object.getOwnPropertyDescriptor(error??{},'message');if(d&&Object.hasOwn(d,'value'))message=d.value;}catch{}
      const prefix='P6_UPLOAD_ASSEMBLY_CREATE_FAILED|CONSTRUCT';
      const suffix=typeof message==='string'&&message.length<=256&&message.startsWith(prefix)?message.slice(prefix.length):null;
      if(suffix!==null&&/^(?:\|(?:OBJECT_CLOSE|READBACK_CLOSE|BUSY_CLOSE|WITNESS_CLOSE|JOURNAL_CLOSE))*$/.test(suffix)){
        for(const code of suffix.split('|').filter(Boolean))note('ASSEMBLY_'+code);
      }else note('ASSEMBLY_CONSTRUCTION_CLOSE_UNCERTAIN');
    }
    primaryPhase=stage;try{await close();}catch{}
    // Never expose options, credential, provider errors or native payloads.
    throw Error('P6_UPLOAD_HOST_PRIMARY_'+primaryPhase+'|CLOSURE_'+(closures.length?closures.join('_'):'RETURNED'));
  }
}
