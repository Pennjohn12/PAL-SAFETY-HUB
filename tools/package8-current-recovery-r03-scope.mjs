// Source-only contract. No runtime/SDK/process/network or filesystem mutation.
import {createHash} from 'node:crypto';
export const C=Object.freeze({repo:'C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB',
  root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-current-recovery-r03',project:'demo-pal-package8-field-read-transactions',
  version:'142d359d7e5f4f5df3e46c7a4d7bf9d11be8e7a36a76384367f0e603133c202c',
  sdk:'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source',
  hostMs:210000,supervisorMs:240000,matrixMs:150000,outputBytes:2097152,
  firestoreJar:'C:/Users/JVPAN/.cache/firebase/emulators/cloud-firestore-emulator-v1.19.8.jar',
  firestoreJarSha256:'9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d',firestoreJarBytes:63634791});
export const normalize=s=>String(s).replaceAll('\\','/');
export const digest=s=>createHash('sha256').update(s).digest('hex');
const fail=()=>{throw Error('P8_CURRENT_RECOVERY_SCOPE_DENIED');};
export const FIRESTORE_RULES="rules_version = '2';\nservice cloud.firestore { match /databases/{database}/documents { match /{document=**} { allow read, write: if false; } } }\n";
export function requireCurrentRecoveryPlan(p){
  if(!p||p.schemaVersion!==1||p.executionAttempt!=='current-recovery-r03'||p.executionSupervisor!=='tools/package8-current-recovery-r03-run.ps1'||
    p.root!==C.root||p.project!==C.project||p.version!==C.version||p.sdk!==C.sdk||p.backend!=='FRESH_LOCAL_FIRESTORE_ONLY'||
    p.hostMs!==C.hostMs||p.supervisorMs!==C.supervisorMs||p.matrixMs!==C.matrixMs||p.cleanup!=='NONE_RETAIN_ALL_EVIDENCE'||
    JSON.stringify(p.ports)!==JSON.stringify({firestore:8095,webchannel:8096,websocket:9152})||
    JSON.stringify(p.fixture)!==JSON.stringify({records:28,creates:28,updates:0,cases:8,objects:0,deletes:0})||
    p.rules?.firestore!==FIRESTORE_RULES||p.firestoreJar!==C.firestoreJar||!/^revision-[a-f0-9]{32}$/.test(p.owner)||
    !Array.isArray(p.ownedPaths)||p.ownedPaths.length!==28||new Set(p.ownedPaths).size!==28||
    !Array.isArray(p.files)||p.files.length<100||p.files.length>20000)fail();
  const seen=new Set();for(const f of p.files){
    if(!f||typeof f.path!=='string'||!f.path.startsWith('C:/')||normalize(f.path)!==f.path||/\/(?:\.|\.\.)(?:\/|$)/.test(f.path)||
      seen.has(f.path.toLowerCase())||!Number.isSafeInteger(f.bytes)||f.bytes<0||!/^[a-f0-9]{64}$/.test(f.sha256))fail();
    seen.add(f.path.toLowerCase());
  }
  for(const required of [p.node,p.java,p.powershell,C.firestoreJar,C.repo+'/PAL_CONTROL/PACKAGE_8_CURRENT_SOURCE_R01.json',
    ...['run.ps1','host.mjs','scope.mjs'].map(s=>C.repo+'/tools/package8-current-recovery-r02-'+s)])
    if(typeof required!=='string'||!seen.has(required.toLowerCase()))fail();
  const jar=p.files.find(f=>f.path===C.firestoreJar);if(jar.bytes!==C.firestoreJarBytes||jar.sha256!==C.firestoreJarSha256)fail();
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
