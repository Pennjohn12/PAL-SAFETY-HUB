// Native Functions SDK registration/disabled-handler check only, separately gated.
// No app initialization, HTTP server/request, database, Auth or emulator API call.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
const repo=fileURLToPath(new URL('../',import.meta.url));
const sdk='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-script-policy-3139c79-r03/candidate';
const names=['changeIncidentReviewerV1','getLinkedEmployeeFieldRecordV1'];
const sha=b=>createHash('sha256').update(b).digest('hex');
const deny=()=>{throw Error('LINKED_FIELD_SDK_CHECK_DENIED');};
export async function qualifyDisabledCandidates({createCandidate,onCall,HttpsError}){
  let backendCalls=0,bodyReads=0;
  const backend=new Proxy({}, {get(){backendCalls++;return deny();}});
  const routes=createCandidate({onCall,HttpsError,db:backend,authApi:backend,Timestamp:class{},FieldValue:class{},
    now:()=>1000,readActivationMode:()=> 'disabled',
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'});
  if(JSON.stringify(Object.keys(routes).sort())!==JSON.stringify(names))return deny();
  for(const name of names){
    const fn=routes[name],e=fn.__endpoint;
    if(typeof fn!=='function'||typeof fn.run!=='function'||e?.platform!=='gcfv2'||
      JSON.stringify(e.region)!=='["us-central1"]'||e.availableMemoryMb!==256||e.timeoutSeconds!==30||
      e.minInstances!==0||e.maxInstances!==1||e.concurrency!==1||e.cpu!==1||
      e.serviceAccountEmail!=='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'||
      !e.callableTrigger||Reflect.ownKeys(e.callableTrigger).length!==0)return deny();
    const request={auth:{uid:'synthetic-server'}};
    Object.defineProperty(request,'data',{enumerable:true,get(){bodyReads++;return deny();}});
    for(const [input,code,message] of [[{},'unauthenticated','Authentication required.'],
      [request,'failed-precondition','Employee-link state is not eligible.']]){
      let denied=false;
      // SDK .run deliberately bypasses HTTP token verification: this checks
      // handler composition only, never authenticates these synthetic values.
      try{await fn.run(input);}catch(error){
        denied=error instanceof HttpsError&&error.code===code&&error.message===message;
      }
      if(!denied)return deny();
    }
  }
  if(backendCalls||bodyReads)return deny();
  return Object.freeze({routes:2,backendCalls:0,bodyReads:0});
}
function readContained(base,relative,maximum=262144){
  const file=path.join(base,relative),real=fs.realpathSync(file),root=fs.realpathSync(base),r=path.relative(root,real),s=fs.lstatSync(file);
  if(!r||path.isAbsolute(r)||r==='..'||r.startsWith('..'+path.sep)||!s.isFile()||s.isSymbolicLink()||s.size>maximum)return deny();
  return fs.readFileSync(file);
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    if(process.argv.length!==3||process.argv[2]!=='--approved-local-sdk-registration')deny();
    if(process.env.GCLOUD_PROJECT!=='demo-pal-linked-field-callable-metadata'||process.env.GOOGLE_CLOUD_PROJECT!=='demo-pal-linked-field-callable-metadata')deny();
    for(const key of ['NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','GOOGLE_APPLICATION_CREDENTIALS',
      'GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIRESTORE_EMULATOR_HOST','FIREBASE_AUTH_EMULATOR_HOST','NPM_TOKEN','NODE_AUTH_TOKEN'])if(process.env[key])deny();
    if(process.version!=='v22.23.2'||sha(fs.readFileSync(process.execPath))!=='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')deny();
    const verifyInputs=()=>{
    const raw=readContained(repo,'PAL_CONTROL/PACKAGE_8_10_CALLABLE_CANDIDATE_SOURCE_MANIFEST.json');
    if(sha(raw)!=='80a7d7961574bedb50d3877f826d3453fde4851bc6bfb2176a7446f701b1f7ec')deny();
    const manifest=JSON.parse(raw);if(manifest.files.length!==42)deny();
    for(const row of manifest.files){
      if(row.source==='generated-candidate-entry')continue;
      if(!/^(functions|functions-employee-link)\/[A-Za-z0-9_.-]+$/.test(row.source)||sha(readContained(repo,row.source))!==row.sourceSha256)deny();
    }
    for(const name of ['pnpm-lock.yaml','node_modules/.pnpm/lock.yaml'])if(sha(readContained(sdk,name))!=='15d0c1745b658d311c4b3d41662af450f93843871b4a102fbd1e9527fba0e48a')deny();
    if(sha(readContained(sdk,'node_modules/firebase-functions/package.json'))!=='abf948edce3e9c6da26008569b03c1f7218ee857820e45d3c5f53e1304eac5e0')deny();
    if(sha(readContained(sdk,'node_modules/firebase-functions/lib/v2/providers/https.js'))!=='d04105582d3f850c4e4729c94963a4f832fd2f4826e689de0bf67e11a3c0a964')deny();
    };
    verifyInputs();
    const sdkRequire=createRequire(path.join(sdk,'package.json'));
    if(fs.realpathSync(sdkRequire.resolve('firebase-functions/v2/https'))!==fs.realpathSync(path.join(sdk,'node_modules/firebase-functions/lib/v2/providers/https.js')))deny();
    const {onCall,HttpsError}=sdkRequire('firebase-functions/v2/https');
    const {createLinkedFieldCallableCandidate:createCandidate}=createRequire(import.meta.url)('../functions/linked-field-callable-candidate.js');
    await qualifyDisabledCandidates({createCandidate,onCall,HttpsError});
    verifyInputs();
    console.log('P8_LINKED_FIELD_REAL_SDK_REGISTRATION_PASS|TWO_DISABLED_ROUTES|NO_BACKEND_CALLS');
  }catch{console.log('P8_LINKED_FIELD_REAL_SDK_REGISTRATION_FAIL');process.exitCode=1;}
}
