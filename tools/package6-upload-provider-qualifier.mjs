// INACTIVE source preparation. SDK ports/credential are supplied only by a future
// separately approved guarded host. Importing this file loads NO SDK or app.
import path from 'node:path';
import * as crypto from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {buildUploadScanQueueSource} from './package6-upload-scan-queue-source.mjs';
import {inspectUploadRecoveryFactoryClosure} from './package6-upload-recovery-closure.mjs';
const PROJECT='pal-safety-hub-staging',NAME='pal-p6-upload-provider-qualification';
const BUCKET='pal-p6-synthetic-upload-source',SCAN='pal-p6-synthetic-upload-scan';
const fail=()=>{throw Error('P6_UPLOAD_PROVIDER_DENIED');};
export function loadUploadProviderQualificationSource(bundle){
  // A self-consistent attacker-created manifest is not approved source.
  if(!isDeepStrictEqual(bundle,buildUploadScanQueueSource()))return fail();
  const checked=inspectUploadRecoveryFactoryClosure(bundle),cache=new Map();
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    if(!Object.hasOwn(checked.files,name))return fail();
    const module={exports:{}};cache.set(name,module);
    new Function('require','module','exports',checked.files[name])(spec=>{
      if(spec==='node:crypto'||spec==='crypto')return crypto;
      if(typeof spec!=='string'||!spec.startsWith('./')||/[\\:\r\n\0]/.test(spec))return fail();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(!path.posix.extname(target))target+='.js';return load(target);
    },module,module.exports);
    return module.exports;
  }
  const result=load(checked.manifest.entry);
  if(typeof result.createUploadRecoveryCallableCandidate!=='function')return fail();
  return result.createUploadRecoveryCallableCandidate;
}
export async function qualifyUploadNativeProviders({bundle,apps,firestore,storage,https,syntheticCredential}){
  let stage='SOURCE',app,db,primary=null,closureFailed=false,appsEmpty=false,touches=0,guardFailure=null;
  const trap=()=>{touches++;return fail();};
  try{
    const factory=loadUploadProviderQualificationSource(bundle);
    if(!syntheticCredential||apps.getApps().length!==0)return fail();
    stage='APP';app=apps.initializeApp({projectId:PROJECT,storageBucket:BUCKET,credential:syntheticCredential},NAME);
    if(app?.options?.projectId!==PROJECT||app.options.storageBucket!==BUCKET||app.options.credential!==syntheticCredential)return fail();
    stage='PROVIDERS';db=firestore.getFirestore(app);const objects=storage.getStorage(app);
    if(db?.projectId!==PROJECT||objects?.app!==app||objects.bucket(BUCKET)?.name!==BUCKET||objects.bucket(SCAN)?.name!==SCAN)return fail();
    if(typeof firestore.FieldValue?.serverTimestamp!=='function'||typeof firestore.FieldValue?.delete!=='function')return fail();
    stage='REGISTRATION';let mode='disabled';
    const serviceAccount='pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com';
    const routes=factory({runtimeOptions:{app,getFirestore:trap,getStorage:trap,HttpsError:https.HttpsError,
      FieldValue:firestore.FieldValue,readActivationMode:()=>mode,expectedBucket:BUCKET,expectedScanBucket:SCAN},onCall:https.onCall,serviceAccount});
    const fn=routes.finalizePublicIntakeUploadV2,e=fn?.__endpoint;
    if(Object.keys(routes).join('|')!=='finalizePublicIntakeUploadV2'||typeof fn?.run!=='function'||e?.platform!=='gcfv2'
      ||JSON.stringify(e.region)!=='["us-central1"]'||e.timeoutSeconds!==120||e.availableMemoryMb!==512||e.maxInstances!==10
      ||e.serviceAccountEmail!==serviceAccount||!e.callableTrigger||Reflect.ownKeys(e.callableTrigger).length
      ||e.secretEnvironmentVariables!==undefined||touches)return fail();
    stage='DISABLED';const request={};Object.defineProperty(request,'data',{enumerable:true,get:trap});
    let denied=false;try{await fn.run(request);}catch(error){denied=error instanceof https.HttpsError&&error.code==='failed-precondition'&&error.message==='Protected upload is unavailable.';}
    if(!denied||touches)return fail();
    stage='MISSING_GRANT';mode='enabled';denied=false;
    try{await fn.run({data:{}});}catch(error){denied=error instanceof https.HttpsError&&error.code==='permission-denied'&&error.message==='A valid PAL upload grant is required.';}
    if(!denied||touches)return fail();
  }catch(error){primary=stage;
    // Retain only the fixed covered-load classification. A dependency may catch
    // a guard error; the host's sticky postflight still decides acceptance.
    try{const d=Object.getOwnPropertyDescriptor(error??{},'code');
      if(d&&Object.hasOwn(d,'value')&&['LOAD_ALIAS_DRIFT','LOAD_RESOLUTION','LOAD_UNPINNED_FILE','LOAD_CONTENT_DRIFT','LOAD_GUARD_DENIAL'].includes(d.value))guardFailure=d.value;
    }catch{}
  }
  finally{
    try{if(db)await db.terminate();}catch{closureFailed=true;}
    try{if(app)await apps.deleteApp(app);}catch{closureFailed=true;}
    try{appsEmpty=apps.getApps().length===0;}catch{closureFailed=true;}
  }
  if(primary||closureFailed||!appsEmpty){const error=Error('P6_UPLOAD_PROVIDER_PRIMARY_'+(primary||'NONE')+'|CLOSURE_'+(closureFailed||!appsEmpty?'FAILED':'PASS'));
    if(guardFailure)error.code=guardFailure;throw error;}
  return Object.freeze({nativeProviderBindings:2,routes:1,disabledDenials:1,missingGrantDenials:1,backendTouches:0,appsRemaining:0});
}
