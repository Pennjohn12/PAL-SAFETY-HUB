// SDK ports are injected ONLY by a separately approved network-denied child.
// Offline tests inject stand-ins. No SDK import, key generation or IO here.
import {loadPayrollReviewRuntimeQualificationSource} from './package6-payroll-review-runtime-qualification.mjs';
const PROJECT='pal-safety-hub-staging',NAME='pal-p6-review-provider-sdk-r01';
const BUCKET='pal-p6-synthetic-provider-bucket';
const fail=()=>{throw Error('P6_PROVIDER_QUALIFICATION_DENIED');};
export async function qualifyPayrollReviewNativeProviders({bundle,apps,firestore,auth,storage,https,syntheticCredential}){
  let app,db,primary=false,close=false,appsEmpty=false,stage='INITIAL',touches=0,guardFailure=null;
  const trap=()=>{touches++;return fail();};
  try{
    const factory=loadPayrollReviewRuntimeQualificationSource(bundle);
    if(apps.getApps().length!==0||!syntheticCredential)return fail();
    stage='APP';app=apps.initializeApp({projectId:PROJECT,storageBucket:BUCKET,credential:syntheticCredential},NAME);
    if(app.options.projectId!==PROJECT||app.options.credential!==syntheticCredential)return fail();
    stage='PROVIDERS';db=firestore.getFirestore(app);const userApi=auth.getAuth(app);
    if(db.projectId!==PROJECT||userApi.app!==app)return fail();
    const files=storage.getStorage(app);if(files.app!==app||files.bucket(BUCKET).name!==BUCKET)return fail();
    stage='RUNTIME';let mode='disabled',syntheticReads=0;
    const options={app,getFirestore:trap,getAuth:()=>Object.freeze({app,async getUser(uid){
      syntheticReads++;if(uid!=='synthetic-reviewer')return fail();return {uid,email:'reviewer@example.invalid',disabled:true,emailVerified:true,tokensValidAfterTime:new Date(0).toISOString()};
    }}),onCall:https.onCall,HttpsError:https.HttpsError,now:()=>1000,readActivationMode:()=>mode,serverTimestamp:trap,
      serviceAccount:'pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com'};
    const routes=factory(options),fn=routes.getSensitivePayrollReviewV1,e=fn?.__endpoint;
    if(Object.keys(routes).join('|')!=='getSensitivePayrollReviewV1'||typeof fn.run!=='function'||e?.platform!=='gcfv2'||JSON.stringify(e.region)!=='["us-central1"]'||
      e.timeoutSeconds!==30||e.availableMemoryMb!==256||e.minInstances!==0||e.maxInstances!==1||e.concurrency!==1||e.cpu!==1||e.serviceAccountEmail!==options.serviceAccount||
      !e.callableTrigger||Reflect.ownKeys(e.callableTrigger).length||e.secretEnvironmentVariables!==undefined)return fail();
    stage='DISABLED';
    const untouched={auth:{uid:'synthetic-reviewer'}};Object.defineProperty(untouched,'data',{enumerable:true,get:trap});
    let denied=false;try{await fn.run(untouched);}catch(error){denied=error instanceof https.HttpsError&&error.code==='failed-precondition'&&error.message==='Protected payroll is unavailable.';}
    if(!denied||touches||syntheticReads)return fail();
    stage='ENABLED_REFUSAL';mode='enabled';
    const request={auth:{uid:'synthetic-reviewer',token:{email:'reviewer@example.invalid',email_verified:true,auth_time:950,iat:950,exp:2000}},data:{}};
    Object.defineProperty(request.data,'payrollId',{enumerable:true,get:trap});
    denied=false;try{await fn.run(request);}catch(error){denied=error instanceof https.HttpsError&&error.message==='Protected payroll is unavailable.';}
    if(!denied||syntheticReads!==1||touches)return fail();
  }catch(error){primary=true;try{const d=Object.getOwnPropertyDescriptor(error??{},'code');
    if(d&&Object.hasOwn(d,'value')&&['LOAD_ALIAS_DRIFT','LOAD_RESOLUTION','LOAD_UNPINNED_FILE','LOAD_CONTENT_DRIFT','LOAD_GUARD_DENIAL'].includes(d.value))guardFailure=d.value;
  }catch{}}
  finally{
    try{if(db)await db.terminate();}catch{close=true;}
    try{if(app)await apps.deleteApp(app);}catch{close=true;}
    try{appsEmpty=apps.getApps().length===0;}catch{close=true;}
  }
  if(primary||close||!appsEmpty){const error=Error('P6_PROVIDER_PRIMARY_'+(primary?stage:'NONE')+'|CLOSURE_'+(close||!appsEmpty?'FAILED':'PASS'));if(guardFailure)error.code=guardFailure;throw error;}
  return Object.freeze({nativeProviderBindings:3,routes:1,syntheticRefusals:1,backendTouches:0,appsRemaining:0});
}
