// Future guarded native check only; this module imports NO SDK and performs no
// app/process/network/evidence operations merely by being imported.
import path from 'node:path';
import * as crypto from 'node:crypto';
import * as util from 'node:util';
import {buildDocumentInitiationSource} from './package6-document-initiation-source.mjs';
const deny=()=>{throw Error('P6_DOCUMENT_PROVIDER_DENIED');};
export function loadDocumentInitiationProviderSource(bundle){
  if(!util.isDeepStrictEqual(bundle,buildDocumentInitiationSource()))return deny();
  const cache=new Map();
  function load(name){
    if(cache.has(name))return cache.get(name).exports;if(!Object.hasOwn(bundle.files,name))return deny();
    const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(bundle.files[name]);
    else new Function('require','module','exports',bundle.files[name])(spec=>{
      if(['crypto','node:crypto'].includes(spec))return crypto;if(spec==='node:util')return util;
      if(typeof spec!=='string'||!spec.startsWith('.')||/[\\:\r\n\0]/.test(spec))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));if(target.startsWith('../')||target.startsWith('/'))return deny();
      if(!path.posix.extname(target))target+='.js';return load(target);
    },module,module.exports);return module.exports;
  }
  const result=load(bundle.manifest.entry);if(typeof result.createDocumentJourneyHostCandidate!=='function')return deny();return result.createDocumentJourneyHostCandidate;
}
export async function qualifyDocumentInitiationNativeProviders({bundle,apps,firestore,auth,storage,https,OAuth2Client,syntheticCredential}){
  let stage='SOURCE',app,db,primary=null,closureFailed=false,appsEmpty=false,touches=0,guardFailure=null;
  const trap=()=>{touches++;return deny();};
  try{
    const factory=loadDocumentInitiationProviderSource(bundle);if(!syntheticCredential||typeof OAuth2Client!=='function'||apps.getApps().length!==0)return deny();
    stage='APP';const sourceBucket='pal-p6-synthetic-document-source',scanBucket='pal-p6-synthetic-document-scan',serviceAccount='pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com';
    app=apps.initializeApp({projectId:'pal-safety-hub-staging',storageBucket:sourceBucket,credential:syntheticCredential},'pal-p6-document-provider-qualification');
    if(app?.options?.credential!==syntheticCredential)return deny();
    stage='PROVIDERS';db=firestore.getFirestore(app);const accounts=auth.getAuth(app),objects=storage.getStorage(app);
    if(db?.projectId!=='pal-safety-hub-staging'||accounts?.app!==app||objects?.app!==app||objects.bucket(sourceBucket)?.name!==sourceBucket||objects.bucket(scanBucket)?.name!==scanBucket)return deny();
    if(typeof objects.bucket(sourceBucket).file('quarantine/synthetic-probe.pdf').createResumableUpload!=='function')return deny();
    stage='REGISTRATION';let httpHandler;
    const routes=factory({app,getFirestore:trap,getAuth:trap,getStorage:trap,FieldValue:firestore.FieldValue,Timestamp:firestore.Timestamp,HttpsError:https.HttpsError,
      onCall:https.onCall,onRequest:(settings,handler)=>{if(httpHandler)return deny();httpHandler=handler;return https.onRequest(settings,handler);},
      OAuth2Client,httpsRequest:trap,setTimer:trap,clearTimer:trap,readActivationMode:()=> 'disabled',
      readAudience:()=> 'https://synthetic-scanner.example.invalid/initial',readScannerPrincipal:()=> 'synthetic-scanner@example.invalid',now:()=>Date.now(),
      expectedBucket:sourceBucket,expectedScanBucket:scanBucket,serviceAccount});
    if(Object.keys(routes).join('|')!==bundle.manifest.routes.join('|')||touches)return deny();
    for(const [name,route]of Object.entries(routes)){
      const e=route?.__endpoint,isHttp=name==='recordInitialScanResultV1';
      const timeout=name==='getPublicIntakeV2'?20:name==='createPublicIntakeUploadV2'?60:name==='finalizePublicIntakeUploadV2'?120:30;
      const memory=name==='finalizePublicIntakeUploadV2'?512:256,max=isHttp?5:['getPublicIntakeV2','updatePublicIntakeV2','createPublicIntakeUploadV2'].includes(name)?20:10;
      if(typeof route!=='function'||e?.platform!=='gcfv2'||JSON.stringify(e.region)!=='["us-central1"]'||e.timeoutSeconds!==timeout||e.availableMemoryMb!==memory||
        e.maxInstances!==max||e.serviceAccountEmail!==serviceAccount||e.secretEnvironmentVariables!==undefined)return deny();
      if(isHttp){if(JSON.stringify(e.httpsTrigger?.invoker)!=='["private"]'||e.callableTrigger!==undefined)return deny();}
      else if(typeof route.run!=='function'||!e.callableTrigger||Reflect.ownKeys(e.callableTrigger).length)return deny();
    }
    stage='DISABLED';const request={method:'POST'};Object.defineProperty(request,'data',{get:trap});Object.defineProperty(request,'body',{get:trap});Object.defineProperty(request,'rawHeaders',{get:trap});
    let denials=0;
    for(const [name,route]of Object.entries(routes))if(name!=='recordInitialScanResultV1'){
      try{await route.run(request);return deny();}catch(error){if(!(error instanceof https.HttpsError)||error.code!=='failed-precondition'||error.message!=='Protected document access is unavailable.')return deny();denials++;}
    }
    let sent;
    await httpHandler(request,{status:code=>({json:body=>{if(sent)return deny();sent={code,body};}})});
    if(denials!==10||JSON.stringify(sent)!=='{"code":403,"body":{"error":"initial-scan-evidence-rejected"}}'||touches)return deny();
  }catch(error){primary=stage;
    try{const d=Object.getOwnPropertyDescriptor(error??{},'code');if(d&&Object.hasOwn(d,'value')&&['LOAD_ALIAS_DRIFT','LOAD_RESOLUTION','LOAD_UNPINNED_FILE','LOAD_CONTENT_DRIFT','LOAD_GUARD_DENIAL'].includes(d.value))guardFailure=d.value;}catch{}
  }finally{
    try{if(db)await db.terminate();}catch{closureFailed=true;}
    try{if(app)await apps.deleteApp(app);}catch{closureFailed=true;}
    try{appsEmpty=apps.getApps().length===0;}catch{closureFailed=true;}
  }
  if(primary||closureFailed||!appsEmpty){const error=Error('P6_DOCUMENT_PROVIDER_PRIMARY_'+(primary||'NONE')+'|CLOSURE_'+(closureFailed||!appsEmpty?'FAILED':'PASS'));if(guardFailure)error.code=guardFailure;throw error;}
  return Object.freeze({nativeProviderBindings:3,routes:11,disabledCallableDenials:10,disabledScannerDenials:1,backendTouches:0,appsRemaining:0});
}
