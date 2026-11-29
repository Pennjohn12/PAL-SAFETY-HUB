'use strict';
// INACTIVE. Generated siblings exist only in the reviewed source bundle.
// Import does not initialize an app, register routes or load a native SDK.
const {createUploadScanQueueCandidate}=require('./public-upload-recovery-runtime-candidate');
const {createSensitiveVaultRoutesCandidate}=require('./sensitive-vault-routes-candidate');
const {createMinimizedPublicIntakeCandidate}=require('./public-intake-minimized-candidate');
const {createMinimizedPublicIntakeUpdateCandidate}=require('./public-intake-update-minimized-candidate');
const {createInitialScanServerCandidate}=require('./initial-scan-server-candidate');
function createDocumentJourneyHostCandidate(options){
  const keys=['app','getFirestore','getAuth','getStorage','FieldValue','Timestamp','HttpsError','onCall','onRequest','OAuth2Client','httpsRequest','setTimer','clearTimer','readActivationMode','readAudience','readScannerPrincipal','now','expectedBucket','expectedScanBucket','serviceAccount'],p={};
  const portsDenied=()=>{throw Error('P6_DOCUMENT_HOST_PORTS_DENIED');};
  if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==keys.length)return portsDenied();
  for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value'))return portsDenied();p[key]=d.value;}
  const functions=['getFirestore','getAuth','getStorage','Timestamp','HttpsError','onCall','onRequest','OAuth2Client','httpsRequest','setTimer','clearTimer','readActivationMode','readAudience','readScannerPrincipal','now'];
  if(functions.some(key=>typeof p[key]!=='function')||typeof p.FieldValue?.serverTimestamp!=='function'||typeof p.FieldValue?.delete!=='function'||
    typeof p.Timestamp.fromDate!=='function'||typeof p.Timestamp.fromMillis!=='function'||typeof p.serviceAccount!=='string'||
    !/^[a-z][a-z0-9-]{4,28}[a-z0-9]@pal-safety-hub-staging\.iam\.gserviceaccount\.com$/.test(p.serviceAccount))return portsDenied();
  const unavailable=()=>{throw new p.HttpsError('failed-precondition','Protected document access is unavailable.');};
  function project(){
    if(p.app?.options?.projectId!=='pal-safety-hub-staging'||p.app.options.storageBucket!==p.expectedBucket||
      [p.expectedBucket,p.expectedScanBucket].some(name=>typeof name!=='string'||!/^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$/.test(name))||
      p.expectedBucket===p.expectedScanBucket)return unavailable();return 'pal-safety-hub-staging';
  }
  function gate(){project();if(p.readActivationMode()!=='enabled')return unavailable();project();}
  project(); // Identity only. No native provider or request at construction.
  function store(){gate();const raw=p.getFirestore(p.app);gate();if(raw?.projectId!=='pal-safety-hub-staging'||typeof raw.collection!=='function'||typeof raw.runTransaction!=='function')return unavailable();return raw;}
  const db={collection(name){gate();const raw=store().collection(name);gate();return raw;},
    async runTransaction(callback){gate();const result=await store().runTransaction(async tx=>{
      gate();const result=await callback({async get(ref){gate();const snap=await tx.get(ref);gate();return snap;},
        create(...args){gate();return tx.create(...args);},set(...args){gate();return tx.set(...args);},update(...args){gate();return tx.update(...args);}});gate();return result;
    });gate();return result;}};
  const authApi={async getUser(uid){gate();const raw=p.getAuth(p.app);gate();if(raw?.app!==p.app||typeof raw.getUser!=='function')return unavailable();const value=await raw.getUser(uid);gate();return value;}};
  const nativeFiles=new WeakMap();
  function bucket(name){return Object.freeze({name,file(...args){
    gate();const storage=p.getStorage(p.app);gate();if(storage?.app!==p.app||typeof storage.bucket!=='function')return unavailable();
    const rawBucket=storage.bucket(name);gate();if(rawBucket?.name!==name||typeof rawBucket.file!=='function')return unavailable();
    const raw=rawBucket.file(...args);gate();
    const wrapped=Object.freeze({async getMetadata(){gate();const value=await raw.getMetadata();gate();return value;},
      async getSignedUrl(spec){gate();const value=await raw.getSignedUrl(spec);gate();return value;},
      async copy(target,spec){gate();if(!nativeFiles.has(target))return unavailable();const value=await raw.copy(nativeFiles.get(target),spec);gate();return value;}});
    nativeFiles.set(wrapped,raw);return wrapped;
  }});}
  const vault=createSensitiveVaultRoutesCandidate({db,authApi,bucket:bucket(p.expectedBucket),rescanBucket:bucket(p.expectedScanBucket),
    FieldValue:p.FieldValue,Timestamp:p.Timestamp,HttpsError:p.HttpsError,readActivationMode:p.readActivationMode,readProjectId:project,readScannerPrincipal:p.readScannerPrincipal});
  const reader=createMinimizedPublicIntakeCandidate({readIntake:async id=>{gate();const snap=await db.collection('newHireIntakes').doc(id).get();gate();return snap;},
    HttpsError:p.HttpsError,readProjectId:project,readActivationMode:p.readActivationMode});
  const writer=createMinimizedPublicIntakeUpdateCandidate({db,FieldValue:p.FieldValue,HttpsError:p.HttpsError,readProjectId:project,readActivationMode:p.readActivationMode});
  const upload=createUploadScanQueueCandidate({app:p.app,getFirestore:p.getFirestore,getStorage:p.getStorage,HttpsError:p.HttpsError,FieldValue:p.FieldValue,
    readActivationMode:p.readActivationMode,expectedBucket:p.expectedBucket,expectedScanBucket:p.expectedScanBucket});
  const finalizer=upload.createFinalizer();
  const routes={};
  function callable(name,handler,timeoutSeconds,memory,maxInstances){
    const route=p.onCall(Object.freeze({region:'us-central1',cors:true,timeoutSeconds,memory,maxInstances,serviceAccount:p.serviceAccount}),async request=>{
      gate();try{const result=await handler(request);gate();return result;}catch(error){if(error instanceof p.HttpsError)throw error;throw new p.HttpsError('unavailable','The protected document operation remains unconfirmed.');}
    });
    if(typeof route!=='function')return portsDenied();routes[name]=route;
  }
  for(const [name,handler]of Object.entries(vault))callable(name,handler,30,'256MiB',10);
  callable('getPublicIntakeV2',reader.getPublicIntakeV2,20,'256MiB',20);
  callable('updatePublicIntakeV2',writer.updatePublicIntakeV2,30,'256MiB',20);
  callable('finalizePublicIntakeUploadV2',finalizer.finalize,120,'512MiB',10);
  const scanner=createInitialScanServerCandidate({onRequest:p.onRequest,serviceAccount:p.serviceAccount,OAuth2Client:p.OAuth2Client,
    httpsRequest:p.httpsRequest,setTimer:p.setTimer,clearTimer:p.clearTimer,createProcessor:ports=>upload.createScannerProcessor(ports),
    readAudience:p.readAudience,readScannerPrincipal:p.readScannerPrincipal,readActivationMode:p.readActivationMode,readProjectId:project,now:p.now,Timestamp:p.Timestamp});
  return Object.freeze({...routes,...scanner});
}
module.exports={createDocumentJourneyHostCandidate};
// No grant issuer/upload initiation, app initialization, deployed IAM/rules,
// configured main replacement, retention or cleanup is silently installed here.
