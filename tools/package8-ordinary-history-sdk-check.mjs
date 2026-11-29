// Prepared for a separately approved complete in-memory CJS/actual SDK check, not HTTP
// authentication, on-disk native module discovery, deployment or activation.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {fileURLToPath} from 'node:url';
import {installNativeSdkNetworkDeny} from './package8-native-sdk-network-deny.mjs';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-ordinary-history-sdk-r01';
const sdk='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-script-policy-3139c79-r03/candidate';
const repo=fileURLToPath(new URL('../',import.meta.url));
const project='demo-pal-ordinary-history-sdk';
const SA='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';
const MANIFEST_SHA='b856d799b94c1ef04df2c081786c583077d03dcc02c72e50f85cdf0acd2b3c73';
const NEW=new Set(['changeIncidentReviewerV1','getLinkedEmployeeFieldRecordV1','listLinkedEmployeeFieldHistoryV1','getIncidentReviewerAssignmentStatusV1','listOrdinaryFieldHistoryV1','getOrdinaryFieldRecordV1']);
const OLD=['approveEmployeeLinkV1','createEmployeeLinkPendingV1','getMyLinkedEmployeeCenterV2','relinkEmployeeIdentityV1',
  'resumeMyEmployeeLinkOperationV1','revokeEmployeeLinkV1','submitLinkedEmployeeFieldFormV2'];
const EXTERNAL=new Set(['node:crypto','firebase-admin','firebase-admin/firestore','firebase-admin/auth','firebase-admin/storage',
  'firebase-functions/v2/https','firebase-functions/params']);
const deny=()=>{throw Error('P8_ORDINARY_HISTORY_SDK_DENIED');};
const sha=b=>createHash('sha256').update(b).digest('hex');
async function qualifyCandidate({files,manifest,external},reconciliation){
  const count=reconciliation?51:50,exportsCount=reconciliation?14:13;
  const expected=[...OLD,...NEW,...(reconciliation?['reconcileLinkedEmployeeFieldSubmissionV1']:[])].sort();
  if(!files||!manifest||!external||manifest.files?.length!==count||Object.keys(files).length!==count||
    JSON.stringify(manifest.callableNames)!==JSON.stringify(expected))return deny();
  const names=new Set();
  for(const row of manifest.files){
    if(typeof row.path!=='string'||!/^[-A-Za-z0-9_.]+(?:\/[-A-Za-z0-9_.]+)*$/.test(row.path)||path.posix.normalize(row.path)!==row.path||
      row.path.split('/').some(p=>p==='.'||p==='..')||names.has(row.path)||!Object.hasOwn(files,row.path)||typeof files[row.path]!=='string'||
      Buffer.byteLength(files[row.path])!==row.bytes||sha(files[row.path])!==row.sha256)return deny();names.add(row.path);
  }
  const cache=new Map();
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    if(!names.has(name))return deny();const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(files[name]);
    else if(name.endsWith('.js')){
      const local=spec=>{
        if(EXTERNAL.has(spec)){if(!Object.hasOwn(external,spec))return deny();return external[spec];}
        if(typeof spec!=='string'||!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
        let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
        if(target==='..'||target.startsWith('../')||target.startsWith('/'))return deny();
        if(!path.posix.extname(target))target+='.js';return load(target);
      };
      new Function('require','module','exports',files[name])(local,module,module.exports);
    }else return deny();return module.exports;
  }
  if(JSON.parse(files['package.json']).main!=='linked-field-candidate.js')return deny();
  const functions=load('linked-field-candidate.js');
  if(JSON.stringify(Object.keys(functions).sort())!==JSON.stringify(manifest.callableNames))return deny();
  const {HttpsError}=external['firebase-functions/v2/https'];
  const parameter=external['firebase-functions/params'].defineString('PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT');
  let bodyReads=0;
  for(const [name,fn] of Object.entries(functions)){
    const e=fn.__endpoint;
    if(typeof fn!=='function'||typeof fn.run!=='function'||e?.platform!=='gcfv2'||JSON.stringify(e.region)!=='["us-central1"]'||
      e.timeoutSeconds!==30||e.availableMemoryMb!==256||e.minInstances!==0||e.maxInstances!==1||e.concurrency!==1||e.cpu!==1||
      !e.callableTrigger||Reflect.ownKeys(e.callableTrigger).length!==0)return deny();
    const ordinary=['listOrdinaryFieldHistoryV1','getOrdinaryFieldRecordV1'].includes(name);
    if(ordinary){if(JSON.stringify(e.secretEnvironmentVariables)!=='[{"key":"PAL_ORDINARY_HISTORY_CURSOR_KEY"}]')return deny();}
    else if(e.secretEnvironmentVariables!==undefined)return deny();
    if(NEW.has(name)||name==='submitLinkedEmployeeFieldFormV2'||name==='reconcileLinkedEmployeeFieldSubmissionV1'){if(e.serviceAccountEmail!==SA)return deny();}
    else{
      const value=e.serviceAccountEmail,d=value&&Object.getOwnPropertyDescriptor(value,'name'),options=value&&Object.getOwnPropertyDescriptor(value,'options');
      if(!value||Object.getPrototypeOf(value)!==Object.getPrototypeOf(parameter)||!d||!Object.hasOwn(d,'value')||
        d.value!=='PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT'||!options||!Object.hasOwn(options,'value')||!options.value||
        Object.getPrototypeOf(options.value)!==Object.prototype||Reflect.ownKeys(options.value).length!==0||
        Reflect.ownKeys(value).length!==2||parameter.value.call(value)!==SA)return deny();
    }
    const request={auth:{uid:'synthetic-disabled-server'}};
    Object.defineProperty(request,'data',{enumerable:true,get(){bodyReads++;return deny();}});
    for(const [input,code,message] of [[{},'unauthenticated','Authentication required.'],
      [request,'failed-precondition','Employee-link state is not eligible.']]){
      let blocked=false;try{await fn.run(input);}catch(error){blocked=error instanceof HttpsError&&error.code===code&&error.message===message;}
      if(!blocked)return deny();
    }
  }
  if(bodyReads!==0)return deny();return Object.freeze({exports:exportsCount,bodyReads:0});
}
export async function qualifyOrdinaryHistoryCandidate(input){return qualifyCandidate(input,false);}
export async function qualifyReconciliationCandidate(input){return qualifyCandidate(input,true);}
function read(base,name,max=262144){
  const file=path.join(base,name),stat=fs.lstatSync(file),real=fs.realpathSync(file),relative=path.relative(fs.realpathSync(base),real);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>max||!relative||path.isAbsolute(relative)||relative==='..'||relative.startsWith('..'+path.sep))return deny();
  return fs.readFileSync(file);
}
export function verifyOrdinaryHistoryInputs(){
  const raw=read(repo,'PAL_CONTROL/PACKAGE_8_10_ORDINARY_HISTORY_SOURCE_MANIFEST.json');if(sha(raw)!==MANIFEST_SHA)return deny();
  const manifest=JSON.parse(raw);
  for(const row of manifest.files)if(row.source!=='generated-candidate-entry'){
    if(!/^(functions|functions-employee-link|assets\/js)\/[-A-Za-z0-9_.]+$/.test(row.source)||sha(read(repo,row.source))!==row.sourceSha256)return deny();
  }
  verifyRetainedSdkInputs();return manifest;
}
export function verifyRetainedSdkInputs(){
  const pins={
    'node_modules/firebase-admin/package.json':'7218ed3b779d8dce4581a51a5a554ff6cb12ea310916d9abe73336e5447f8000',
    'node_modules/firebase-functions/package.json':'abf948edce3e9c6da26008569b03c1f7218ee857820e45d3c5f53e1304eac5e0',
    'pnpm-lock.yaml':'15d0c1745b658d311c4b3d41662af450f93843871b4a102fbd1e9527fba0e48a',
    'node_modules/.pnpm/lock.yaml':'15d0c1745b658d311c4b3d41662af450f93843871b4a102fbd1e9527fba0e48a',
    'node_modules/firebase-admin/lib/index.js':'75839b6601d5fbf0854ae2049e7868a713aee340b0a4d65e7ba83291a2f7c9cd',
    'node_modules/firebase-admin/lib/app/index.js':'8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b',
    'node_modules/firebase-admin/lib/firestore/index.js':'6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98',
    'node_modules/firebase-admin/lib/auth/index.js':'54bda799ba9b930882cc0efdf48b7c1f2f8440e6c4ed094796a734c3f19206f2',
    'node_modules/firebase-admin/lib/storage/index.js':'79417dd5feab71114e4d6d504fac1282c559c631b878b783e5c52f556d69416b',
    'node_modules/firebase-functions/lib/v2/providers/https.js':'d04105582d3f850c4e4729c94963a4f832fd2f4826e689de0bf67e11a3c0a964',
    'node_modules/firebase-functions/lib/params/index.js':'90496b7e39236b80a73f48d58869682aa0f6ef09f54235714fb63160796e7890',
    'node_modules/firebase-functions/lib/v2/options.js':'bc4c28b3060367ad14a9bce2fffdea18ef79e79c7ffda84e653d9e19e0f27fcb',
    'node_modules/firebase-functions/lib/params/types.js':'3a66c9fb62e31ab35744c6070ea5f13eded9bca9a5a22e7461b46e693dc258b7'
  };
  for(const [name,pin] of Object.entries(pins))if(sha(read(sdk,name))!==pin)return deny();return true;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  let stage='GUARD';
  try{
    if(process.argv.length!==3||process.argv[2]!=='--approved-ordinary-history-sdk'||process.env.GCLOUD_PROJECT!==project||
      process.env.GOOGLE_CLOUD_PROJECT!==project||process.env.PAL_EMPLOYEE_LINK_ACTIVATION_MODE!=='disabled'||
      process.env.PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT!==SA||process.env.FIREBASE_CONFIG!==JSON.stringify({projectId:project}))deny();
    for(const key of ['PAL_ORDINARY_HISTORY_CURSOR_KEY','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','GOOGLE_APPLICATION_CREDENTIALS',
      'GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIRESTORE_EMULATOR_HOST','FIREBASE_AUTH_EMULATOR_HOST','NPM_TOKEN','NODE_AUTH_TOKEN'])if(process.env[key])deny();
    if(process.version!=='v22.23.2'||sha(fs.readFileSync(process.execPath))!=='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')deny();
    stage='PINS';const manifest=verifyOrdinaryHistoryInputs(),bundle=JSON.parse(read(root,'offline.stdout',1048576));
    if(JSON.stringify(bundle.manifest)!==JSON.stringify(manifest))deny();
    stage='NETWORK_GUARD';const builtins=createRequire(import.meta.url),slots=[];
    const add=(owner,keys)=>keys.forEach(key=>{if(typeof owner[key]==='function')slots.push({owner,key});else deny();});
    add(builtins('node:net').Socket.prototype,['connect']);add(builtins('node:net').Server.prototype,['listen']);
    add(builtins('node:tls'),['connect']);add(builtins('node:http'),['request','get']);add(builtins('node:https'),['request','get']);
    add(builtins('node:http2'),['connect']);add(builtins('node:dgram'),['createSocket']);
    for(const owner of [builtins('node:dns'),builtins('node:dns').promises])add(owner,['lookup','resolve','resolve4','resolve6','reverse']);
    add(builtins('node:child_process'),['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork']);
    add(builtins('node:worker_threads'),['Worker']);add(globalThis,['fetch']);
    const guard=installNativeSdkNetworkDeny(slots);syncBuiltinESMExports();
    stage='SDK';const loadSdk=createRequire(sdk+'/package.json'),external={'node:crypto':builtins('node:crypto')};
    const targets={'firebase-admin':'firebase-admin/lib/index.js','firebase-admin/app':'firebase-admin/lib/app/index.js',
      'firebase-admin/firestore':'firebase-admin/lib/firestore/index.js','firebase-admin/auth':'firebase-admin/lib/auth/index.js',
      'firebase-admin/storage':'firebase-admin/lib/storage/index.js','firebase-functions/v2/https':'firebase-functions/lib/v2/providers/https.js',
      'firebase-functions/params':'firebase-functions/lib/params/index.js'};
    for(const [spec,name] of Object.entries(targets))if(fs.realpathSync(loadSdk.resolve(spec))!==fs.realpathSync(sdk+'/node_modules/'+name))deny();
    for(const spec of EXTERNAL)if(spec!=='node:crypto')external[spec]=loadSdk(spec);
    const appApi=loadSdk('firebase-admin/app');if(appApi.getApps().length!==0)deny();
    try{
      stage='COMPOSITION';await qualifyOrdinaryHistoryCandidate({...bundle,external});
      const apps=appApi.getApps();if(apps.length!==1||apps[0].name!=='[DEFAULT]'||apps[0].options.projectId!==project)deny();
    }finally{for(const app of appApi.getApps())await appApi.deleteApp(app);}
    if(appApi.getApps().length!==0||guard.blocked()!==0)deny();
    stage='POSTFLIGHT';verifyOrdinaryHistoryInputs();
    console.log('P8_ORDINARY_HISTORY_SDK_PASS|THIRTEEN_DISABLED_EXPORTS|NO_REQUEST_ATTEMPTS|APP_DISPOSED');
  }catch{console.log('P8_ORDINARY_HISTORY_SDK_FAIL|'+stage);process.exitCode=1;}
}
