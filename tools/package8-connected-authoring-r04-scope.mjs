// Source-only contract. No runtime/SDK/process/network or filesystem mutation.
import {createHash} from 'node:crypto';
export const C=Object.freeze({repo:'C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB',
  root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-connected-authoring-r04',project:'demo-pal-package8-field-read-transactions',
  version:'9ff585eba63032d89a9200120ab3a878b2695de3462bbfbf146f718d85f9f3c8',
  sdk:'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source',
  hostMs:190000,supervisorMs:240000,matrixMs:130000,closureMs:30000,outputBytes:2097152,
  planBytes:2097152,metadataBytes:524288,snapshotBytes:131072,totalEvidenceBytes:16777216,
  firestoreJar:'C:/Users/JVPAN/.cache/firebase/emulators/cloud-firestore-emulator-v1.19.8.jar',
  firestoreJarSha256:'9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d',firestoreJarBytes:63634791});
export const normalize=s=>String(s).replaceAll('\\','/');
export const digest=s=>createHash('sha256').update(s).digest('hex');
const fail=()=>{throw Error('P8_CURRENT_RECOVERY_SCOPE_DENIED');};
export const FIRESTORE_RULES="rules_version = '2';\nservice cloud.firestore { match /databases/{database}/documents { match /{document=**} { allow read, write: if false; } } }\n";
export function requireConnectedAuthoringPlan(p){
  if(!p||p.schemaVersion!==1||p.executionAttempt!=='connected-authoring-r04'||p.executionSupervisor!=='tools/package8-connected-authoring-r04-run.ps1'||
    p.root!==C.root||p.project!==C.project||p.version!==C.version||p.sdk!==C.sdk||p.backend!=='FRESH_LOCAL_FIRESTORE_ONLY'||
    p.hostMs!==C.hostMs||p.supervisorMs!==C.supervisorMs||p.matrixMs!==C.matrixMs||p.cleanup!=='NONE_RETAIN_ALL_EVIDENCE'||
    JSON.stringify(p.ports)!==JSON.stringify({firestore:8095,webchannel:8096,websocket:9152})||
    JSON.stringify(p.fixture)!==JSON.stringify({records:14,creates:14,updates:0,cases:6,objects:0,deletes:0,maximumCallerOperations:12,collectionQueries:0})||
    p.rules?.firestore!==FIRESTORE_RULES||p.firestoreJar!==C.firestoreJar||p.owner!=='revision-6a1438c90b2d48c5a21f7dc49386e0b1'||
    !Array.isArray(p.ownedPaths)||p.ownedPaths.length!==14||new Set(p.ownedPaths).size!==14||
    !Array.isArray(p.files)||p.files.length<100||p.files.length>20000)fail();
  const seen=new Set();for(const f of p.files){
    if(!f||typeof f.path!=='string'||!f.path.startsWith('C:/')||normalize(f.path)!==f.path||/\/(?:\.|\.\.)(?:\/|$)/.test(f.path)||
      seen.has(f.path.toLowerCase())||!Number.isSafeInteger(f.bytes)||f.bytes<0||!/^[a-f0-9]{64}$/.test(f.sha256))fail();
    seen.add(f.path.toLowerCase());
  }
  for(const required of [p.node,p.java,p.powershell,C.firestoreJar,C.repo+'/PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R07.json',
    ...['run.ps1','host.mjs','scope.mjs','plan.mjs'].map(s=>C.repo+'/tools/package8-connected-authoring-r04-'+s)])
    if(typeof required!=='string'||!seen.has(required.toLowerCase()))fail();
  const jar=p.files.find(f=>f.path===C.firestoreJar);if(jar.bytes!==C.firestoreJarBytes||jar.sha256!==C.firestoreJarSha256)fail();
  const source=p.files.find(f=>f.path===C.repo+'/PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R07.json');
  if(source.bytes!==647692||source.sha256!=='f5388e028bc47c9943f55d01e98a1d4f45a4601a853f8baafaf792d2963f0662'||p.provenance?.currentSourceFiles!==82)fail();
  if(p.finalSnapshot?.records!==14||p.finalSnapshot?.maximumBytes!==C.snapshotBytes||p.limits?.streamBytes!==C.outputBytes||
    p.limits?.hostMetadataBytes!==C.metadataBytes||p.limits?.approvedPlanBytes!==C.planBytes||p.limits?.totalEvidenceBytes!==C.totalEvidenceBytes||p.closureMs!==C.closureMs)fail();
  return p;
}
export function firestoreArguments(p){return ['-Duser.language=en','-Djava.net.preferIPv4Stack=true','-jar',p.firestoreJar,
  '--host','127.0.0.1','--port','8095','--webchannel_port','8096','--websocket_port','9152','--project_id',C.project,
  '--single_project_mode','true','--rules',C.root+'/candidate/firestore.p8.rules'];}
export function loopbackOptions(args){
  let o=args[0],callback;
  if(Array.isArray(o)){callback=o[1];o=o[0];}
  else if(typeof o==='number'||typeof o==='string'){o={port:o,host:args[1]};callback=args[2];}
  else callback=args[1];
  if(!o||![Object.prototype,null].includes(Object.getPrototypeOf(o)))fail();
  const own=k=>{const d=Object.getOwnPropertyDescriptor(o,k);if(d&&!Object.hasOwn(d,'value'))fail();return d?.value;};
  const host=own('host'),port=own('port');
  if(!['127.0.0.1','localhost'].includes(host)||!(port===8095||port==='8095')||own('fd')!==undefined||
    (own('path')!==undefined&&own('path')!==null)||own('localAddress')!==undefined||own('lookup')!==undefined||
    !(callback===undefined||callback===null||typeof callback==='function'))fail();
  return [{host:'127.0.0.1',port:8095},callback];
}
