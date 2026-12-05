// Derived from reviewed server-pending checker SHA7201da72...; old checker untouched.
// Separately approval-gated actual SDK check. No HTTP/Auth/Firestore acceptance.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {fileURLToPath} from 'node:url';
import {buildDailySafetyRevisionSource as buildServerPendingSource} from './package8-daily-safety-revision-source.mjs';
import {qualifyDailySafetyRevisionCandidate as qualifyServerPendingCandidate} from './package8-daily-safety-revision-sdk-qualifier.mjs';
import {installNativeSdkNetworkDeny} from './package8-native-sdk-network-deny.mjs';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-daily-revision-sdk-r01';
const sdk='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source';
const repo=fileURLToPath(new URL('../',import.meta.url)),project='demo-pal-daily-revision-sdk';
const SA='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';
const sha=b=>createHash('sha256').update(b).digest('hex');
const deny=()=>{throw Error('P8_DAILY_REVISION_SDK_DENIED');};
function read(base,name,max=262144){
  const file=path.join(base,name),stat=fs.lstatSync(file),relative=path.relative(fs.realpathSync(base),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>max||!relative||path.isAbsolute(relative)||relative==='..'||relative.startsWith('..'+path.sep))return deny();
  return fs.readFileSync(file);
}
export const PATCHED_SDK_ROOT=sdk;
export const PATCHED_SDK_PINS=Object.freeze({
  "node_modules/firebase-admin/package.json": "7218ed3b779d8dce4581a51a5a554ff6cb12ea310916d9abe73336e5447f8000",
  "node_modules/firebase-functions/package.json": "abf948edce3e9c6da26008569b03c1f7218ee857820e45d3c5f53e1304eac5e0",
  "pnpm-lock.yaml": "cbf1501b370898767dc0e7178d7f46f5ecb62a4be96d1dcd3679c1460ec0d7ef",
  "node_modules/.pnpm/lock.yaml": "cbf1501b370898767dc0e7178d7f46f5ecb62a4be96d1dcd3679c1460ec0d7ef",
  "node_modules/firebase-admin/lib/index.js": "75839b6601d5fbf0854ae2049e7868a713aee340b0a4d65e7ba83291a2f7c9cd",
  "node_modules/firebase-admin/lib/app/index.js": "8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b",
  "node_modules/firebase-admin/lib/firestore/index.js": "6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98",
  "node_modules/firebase-admin/lib/auth/index.js": "54bda799ba9b930882cc0efdf48b7c1f2f8440e6c4ed094796a734c3f19206f2",
  "node_modules/firebase-admin/lib/storage/index.js": "79417dd5feab71114e4d6d504fac1282c559c631b878b783e5c52f556d69416b",
  "node_modules/firebase-functions/lib/v2/providers/https.js": "d04105582d3f850c4e4729c94963a4f832fd2f4826e689de0bf67e11a3c0a964",
  "node_modules/firebase-functions/lib/params/index.js": "90496b7e39236b80a73f48d58869682aa0f6ef09f54235714fb63160796e7890",
  "node_modules/firebase-functions/lib/v2/options.js": "bc4c28b3060367ad14a9bce2fffdea18ef79e79c7ffda84e653d9e19e0f27fcb",
  "node_modules/firebase-functions/lib/params/types.js": "3a66c9fb62e31ab35744c6070ea5f13eded9bca9a5a22e7461b46e693dc258b7",
  "package.json": "d2a7bc51d10d06766b462273f0c5e6b5c3aa688ae616b5f9792b0bac0f0fe419",
  "pnpm-workspace.yaml": "f7f8cecd461c9a1150b6dd1e13020daa8b0d786d45e01eb19803d498e29c567d",
  "node_modules/@google-cloud/functions-framework/package.json": "4a12b753dc9489e7c4178ab35659a123c1d2fd286df7b71913f0c6aafa30d3b8",
  "node_modules/.pnpm/body-parser@2.4.0/node_modules/body-parser/package.json": "9410a56eb52cfe53ec48f013c872d4d336bb1cad66ea166bf3d97d2807bf542a",
  "node_modules/.pnpm/fast-uri@3.1.9/node_modules/fast-uri/package.json": "06728ad83c4df979c6895d089452622441e34afe9b1c24584e2acac8d94a2876",
  "node_modules/.pnpm/qs@6.16.1/node_modules/qs/package.json": "cf56c0fdeb9588f3708f93c3a91004c6726f67ed7b5123f460a26f49cda79125"
});
export function verifyServerPendingInputs(readSdk=name=>read(sdk,name)){
  const raw=read(repo,'PAL_CONTROL/PACKAGE_8_10_DAILY_REVISION_SOURCE_MANIFEST.json');
  if(sha(raw)!=='5ea90b303281010aab925662f8a7ad74a1a44ee247c411117180b566a996e91d')deny();
  const manifest=JSON.parse(raw),current=buildServerPendingSource();
  if(JSON.stringify(current.manifest)!==JSON.stringify(manifest))deny();
  for(const [name,pin] of Object.entries(PATCHED_SDK_PINS))if(sha(readSdk(name))!==pin)deny();
  const audit=read(path.dirname(sdk),'fixture-zero.stdout');
  if(sha(audit)!=='a2bd679a8e7117aec6211774d795772690a02ee111db0dda85e34fd95607cfa3')deny();
  // Resolution only, not execution: entry/peer targets must stay in this exact
  // reviewed tree. Actual imports still occur only after the runtime guard.
  const resolve=createRequire(sdk+'/package.json');
  for(const name of ['firebase-admin','firebase-functions/v2/https','firebase-functions/params']){
    const target=fs.realpathSync(resolve.resolve(name)),relative=path.relative(fs.realpathSync(sdk),target);
    if(!relative||relative.startsWith('..')||path.isAbsolute(relative))deny();
  }
  const functionsRequire=createRequire(fs.realpathSync(sdk+'/node_modules/firebase-functions/package.json'));
  if(fs.realpathSync(functionsRequire.resolve('firebase-admin'))!==fs.realpathSync(resolve.resolve('firebase-admin')))deny();
  return current;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  let stage='GUARD';
  try{
    if(process.argv.length!==3||process.argv[2]!=='--approved-daily-revision-sdk'||process.env.GCLOUD_PROJECT!==project||
      process.env.GOOGLE_CLOUD_PROJECT!==project||process.env.PAL_EMPLOYEE_LINK_ACTIVATION_MODE!=='disabled'||
      process.env.METADATA_SERVER_DETECTION!=='none'||process.env.PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT!==SA||process.env.FIREBASE_CONFIG!==JSON.stringify({projectId:project}))deny();
    for(const key of ['PAL_ORDINARY_HISTORY_CURSOR_KEY','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED',
      'GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIRESTORE_EMULATOR_HOST',
      'FIREBASE_AUTH_EMULATOR_HOST','NPM_TOKEN','NODE_AUTH_TOKEN'])if(process.env[key])deny();
    if(process.version!=='v22.23.2'||sha(fs.readFileSync(process.execPath))!=='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')deny();
    stage='PINS';const current=verifyServerPendingInputs(),bundle=JSON.parse(read(root,'offline.stdout',1048576));
    if(JSON.stringify(bundle.manifest)!==JSON.stringify(current.manifest)||JSON.stringify(bundle.files)!==JSON.stringify(current.files))deny();
    const marker=fs.openSync(path.join(root,'SDK_STARTED'),'wx');
    try{fs.writeFileSync(marker,'P8_DAILY_REVISION_SDK_STARTED');fs.fsyncSync(marker);}finally{fs.closeSync(marker);}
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
      stage='COMPOSITION';await qualifyServerPendingCandidate({...bundle,external});
      const apps=appApi.getApps();if(apps.length!==1||apps[0].name!=='[DEFAULT]'||apps[0].options.projectId!==project)deny();
    }finally{for(const app of appApi.getApps())await appApi.deleteApp(app);}
    if(appApi.getApps().length!==0||guard.blocked()!==0)deny();
    stage='POSTFLIGHT';verifyServerPendingInputs();
    console.log('P8_DAILY_REVISION_SDK_PASS|SEVENTEEN_DISABLED_EXPORTS|EIGHT_DISABLED_METHODS|NO_REQUEST_ATTEMPTS|APP_DISPOSED');
  }catch{console.log('P8_DAILY_REVISION_SDK_FAIL|'+stage);process.exitCode=1;}
}
