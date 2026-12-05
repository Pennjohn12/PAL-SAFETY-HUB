// Separately approval-gated actual SDK check. No HTTP/Auth/Firestore acceptance.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {fileURLToPath} from 'node:url';
import {buildReconciliationSource} from './package8-reconciliation-source.mjs';
import {qualifyReconciliationCandidate,verifyRetainedSdkInputs} from './package8-ordinary-history-sdk-check.mjs';
import {installNativeSdkNetworkDeny} from './package8-native-sdk-network-deny.mjs';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reconciliation-sdk-r01';
const sdk='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-script-policy-3139c79-r03/candidate';
const repo=fileURLToPath(new URL('../',import.meta.url)),project='demo-pal-reconciliation-sdk';
const SA='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';
const sha=b=>createHash('sha256').update(b).digest('hex');
const deny=()=>{throw Error('P8_RECONCILIATION_SDK_DENIED');};
function read(base,name,max=262144){
  const file=path.join(base,name),stat=fs.lstatSync(file),relative=path.relative(fs.realpathSync(base),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>max||!relative||path.isAbsolute(relative)||relative==='..'||relative.startsWith('..'+path.sep))return deny();
  return fs.readFileSync(file);
}
export function verifyReconciliationInputs(){
  const raw=read(repo,'PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_SOURCE_MANIFEST.json');
  if(sha(raw)!=='919cb5be451dee3aa0ed8a489f11d6bcc017f12645745de3b3aaa7c034ed6659')deny();
  const manifest=JSON.parse(raw),current=buildReconciliationSource();
  if(JSON.stringify(current.manifest)!==JSON.stringify(manifest))deny();
  verifyRetainedSdkInputs();return current;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  let stage='GUARD';
  try{
    if(process.argv.length!==3||process.argv[2]!=='--approved-reconciliation-sdk'||process.env.GCLOUD_PROJECT!==project||
      process.env.GOOGLE_CLOUD_PROJECT!==project||process.env.PAL_EMPLOYEE_LINK_ACTIVATION_MODE!=='disabled'||
      process.env.PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT!==SA||process.env.FIREBASE_CONFIG!==JSON.stringify({projectId:project}))deny();
    for(const key of ['PAL_ORDINARY_HISTORY_CURSOR_KEY','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED',
      'GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIRESTORE_EMULATOR_HOST',
      'FIREBASE_AUTH_EMULATOR_HOST','NPM_TOKEN','NODE_AUTH_TOKEN'])if(process.env[key])deny();
    if(process.version!=='v22.23.2'||sha(fs.readFileSync(process.execPath))!=='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')deny();
    stage='PINS';const current=verifyReconciliationInputs(),bundle=JSON.parse(read(root,'offline.stdout',1048576));
    if(JSON.stringify(bundle.manifest)!==JSON.stringify(current.manifest)||JSON.stringify(bundle.files)!==JSON.stringify(current.files))deny();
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
    for(const spec of Object.keys(targets))if(spec!=='firebase-admin/app')external[spec]=loadSdk(spec);
    const appApi=loadSdk('firebase-admin/app');if(appApi.getApps().length!==0)deny();
    try{
      stage='COMPOSITION';await qualifyReconciliationCandidate({...bundle,external});
      const apps=appApi.getApps();if(apps.length!==1||apps[0].name!=='[DEFAULT]'||apps[0].options.projectId!==project)deny();
    }finally{for(const app of appApi.getApps())await appApi.deleteApp(app);}
    if(appApi.getApps().length!==0||guard.blocked()!==0)deny();
    stage='POSTFLIGHT';verifyReconciliationInputs();
    console.log('P8_RECONCILIATION_SDK_PASS|FOURTEEN_DISABLED_EXPORTS|NO_REQUEST_ATTEMPTS|APP_DISPOSED');
  }catch{console.log('P8_RECONCILIATION_SDK_FAIL|'+stage);process.exitCode=1;}
}
