// ONE separately approved, network-denied native SDK registration check.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {fileURLToPath} from 'node:url';
import {buildPayrollReviewCallableSource} from './package6-payroll-review-callable-source.mjs';
import {qualifyPayrollReviewCallable} from './package6-payroll-review-sdk-qualifier.mjs';
import {installNativeSdkNetworkDeny} from './package8-native-sdk-network-deny.mjs';
const repo=fileURLToPath(new URL('../',import.meta.url)),sdk='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source',root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-review-callable-sdk-r01',project='demo-pal-p6-review-sdk';
const sha=b=>createHash('sha256').update(b).digest('hex'),deny=()=>{throw Error('P6_REVIEW_SDK_DENIED');};
function read(base,name,max=262144){
  const file=path.join(base,name),stat=fs.lstatSync(file),relative=path.relative(fs.realpathSync(base),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>max||!relative||relative.startsWith('..')||path.isAbsolute(relative))return deny();return fs.readFileSync(file);
}
// Reuse the exact nineteen retained-source pins as DATA, never evaluate/import
// the historical check or adopt its older app/package/profile.
export function verifyPayrollReviewSdkInputs(){
  const inventory=read(repo,'tools/package8-server-pending-sdk-check.mjs');
  if(sha(inventory)!=='7201da722c9c29d3794e19226ab81fcc638c1853ff99f19e04bb0100977dcd64')return deny();
  const match=inventory.toString('utf8').match(/export const PATCHED_SDK_PINS=Object\.freeze\((\{[\s\S]*?\})\);/);if(!match)return deny();
  const pins=JSON.parse(match[1]);if(Object.keys(pins).length!==19)return deny();
  for(const [name,pin]of Object.entries(pins)){if(typeof pin!=='string'||!/^[a-f0-9]{64}$/.test(pin)||sha(read(sdk,name))!==pin)return deny();}
  if(sha(read(path.dirname(sdk),'fixture-zero.stdout'))!=='a2bd679a8e7117aec6211774d795772690a02ee111db0dda85e34fd95607cfa3')return deny();
  const resolve=createRequire(sdk+'/package.json');
  for(const [spec,target]of [['firebase-functions/v2/https','firebase-functions/lib/v2/providers/https.js'],['firebase-admin/app','firebase-admin/lib/app/index.js']])if(fs.realpathSync(resolve.resolve(spec))!==fs.realpathSync(sdk+'/node_modules/'+target))return deny();
  return buildPayrollReviewCallableSource();
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  let stage='SCOPE';
  try{
    if(process.argv.length!==3||!['--source-only','--approved-p6-review-sdk'].includes(process.argv[2])||process.env.GCLOUD_PROJECT!==project||process.env.GOOGLE_CLOUD_PROJECT!==project||process.env.PAL_P6_REVIEW_SDK_MODE!=='disabled'||process.env.FIREBASE_CONFIG!==JSON.stringify({projectId:project}))deny();
    for(const key of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIRESTORE_EMULATOR_HOST','FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','NPM_TOKEN','NODE_AUTH_TOKEN','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY'])if(process.env[key])deny();
    if(process.version!=='v22.23.2'||sha(fs.readFileSync(process.execPath))!=='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')deny();
    stage='PINS';const bundle=verifyPayrollReviewSdkInputs();
    if(process.argv[2]==='--source-only'){console.log(JSON.stringify(bundle));}
    else{
      if(JSON.stringify(JSON.parse(read(root,'offline.stdout',1048576)))!==JSON.stringify(bundle))deny();
      stage='NETWORK_GUARD';const builtins=createRequire(import.meta.url),slots=[];
      const add=(owner,keys)=>keys.forEach(key=>{if(typeof owner[key]!=='function')deny();slots.push({owner,key});});
      add(builtins('node:net').Socket.prototype,['connect']);add(builtins('node:net').Server.prototype,['listen']);add(builtins('node:tls'),['connect']);
      for(const name of ['node:http','node:https'])add(builtins(name),['request','get']);add(builtins('node:http2'),['connect']);add(builtins('node:dgram'),['createSocket']);
      for(const owner of [builtins('node:dns'),builtins('node:dns').promises])add(owner,['lookup','resolve','resolve4','resolve6','reverse']);
      add(builtins('node:child_process'),['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork']);add(builtins('node:worker_threads'),['Worker']);add(globalThis,['fetch']);
      const guard=installNativeSdkNetworkDeny(slots);syncBuiltinESMExports();
      stage='SDK';const load=createRequire(sdk+'/package.json'),apps=load('firebase-admin/app');if(apps.getApps().length!==0)deny();
      const https=load('firebase-functions/v2/https');stage='QUALIFICATION';await qualifyPayrollReviewCallable({bundle,https});
      if(apps.getApps().length!==0||guard.blocked()!==0)deny();stage='POSTFLIGHT';verifyPayrollReviewSdkInputs();
      console.log('P6_REVIEW_SDK_PASS|ONE_DISABLED_ROUTE|NO_APP_INIT|NO_REQUEST_ATTEMPTS');
    }
  }catch{console.log('P6_REVIEW_SDK_FAIL|'+stage);process.exitCode=1;}
}
