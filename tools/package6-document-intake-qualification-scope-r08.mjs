// Inactive scope/assembly for the existing supervisor and complete intake runtime.
// No SDK, native construction, backend, socket, generated file or process on import.
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {buildDocumentIntakeFactorySource} from './package6-document-intake-runtime-factory-source.mjs';
import {prepareDocumentIntakeServerNetworkSource} from './package6-document-intake-runtime-network-source.mjs';
import {prepareDocumentServerClientNativeWrapperSource} from './package6-document-server-client-native-wrapper-source.mjs';
export const INTAKE_LOCAL=Object.freeze({
  root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-intake-qualification-r08',
  attempt:'document-intake-qualification-r08',runner:'tools/package6-document-intake-qualification-run-r08.ps1',
  repo:'C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB',
  project:'pal-safety-hub-staging',backend:'FRESH_LOCAL_FIRESTORE_ONLY',
  version:'0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7',
  host:'127.0.0.1',firestore:8095,webchannel:8096,websocket:9152,http:8099,
  hostMs:210000,closeMs:20000,supervisorMs:240000,streamBytes:2097152,clientBytes:2048,
  firestoreJar:'C:/Users/JVPAN/.cache/firebase/emulators/cloud-firestore-emulator-v1.19.8.jar',
  firestoreJarBytes:63634791,firestoreJarSha256:'9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d',
  firestoreRules:'56ec6b98364b77b0b81faf0c5a3e7057fc0b975cb6e7a76cbf1b6c26d68a78f3'
});
export const digest=value=>createHash('sha256').update(value).digest('hex');
export const normalize=value=>String(value).replaceAll('\\','/');
const denied=reason=>{throw Error('P6_INTAKE_LOCAL_'+reason);};
export function requireIntakeLocalPlan(plan){
  const c=INTAKE_LOCAL;
  if(!plan||plan.schemaVersion!==1||plan.executionAttempt!=='document-intake-qualification-r08'||
    plan.executionSupervisor!=='tools/package6-document-intake-qualification-run-r08.ps1'||
    plan.root!==c.root||plan.project!==c.project||plan.backend!==c.backend||plan.version!==c.version||
    plan.hostMs!==c.hostMs||plan.supervisorMs!==c.supervisorMs||plan.cleanup!=='NONE_RETAIN_ALL_EVIDENCE'||
    JSON.stringify(plan.ports)!==JSON.stringify({firestore:8095,webchannel:8096,websocket:9152,http:8099})||
    JSON.stringify(plan.fixture)!==JSON.stringify({records:3,creates:3,updates:1,commits:2,cases:8,journalLines:5,objects:0,deletes:0})||
    !Array.isArray(plan.files)||plan.files.length<20||plan.files.length>20000||
    plan.firestoreJar!==c.firestoreJar||typeof plan.rules?.firestore!=='string'||digest(plan.rules.firestore)!==c.firestoreRules)denied('PLAN');
  const seen=new Set();
  for(const row of plan.files){
    if(!row||typeof row.path!=='string'||!/^C:\//.test(row.path)||normalize(row.path)!==row.path||
      /\/(?:\.|\.\.)\//.test(row.path)||seen.has(row.path.toLowerCase())||
      !Number.isSafeInteger(row.bytes)||row.bytes<0||!/^[a-f0-9]{64}$/.test(row.sha256))denied('PIN_SHAPE');
    seen.add(row.path.toLowerCase());
  }
  for(const required of [plan.node,plan.java,c.firestoreJar,
    ...['host-r08.mjs','scope-r08.mjs','run-r08.ps1'].map(s=>c.repo+'/tools/package6-document-intake-qualification-'+s)]){
    if(typeof required!=='string'||!seen.has(required.toLowerCase()))denied('REQUIRED_PIN');
  }
  const jar=plan.files.find(r=>r.path===c.firestoreJar);
  if(jar.bytes!==c.firestoreJarBytes||jar.sha256!==c.firestoreJarSha256)denied('JAR_PIN');
  return plan;
}
export function intakeFirestoreArguments(plan){
  return ['-Duser.language=en','-Djava.net.preferIPv4Stack=true','-jar',plan.firestoreJar,
    '--host','127.0.0.1','--port','8095','--webchannel_port','8096','--websocket_port','9152',
    '--project_id',INTAKE_LOCAL.project,'--single_project_mode','true','--rules',INTAKE_LOCAL.root+'/candidate/firestore.p6.rules'];
}
// Descriptor-owned native binding for the already-reviewed journal writer.
// The model's four ports remain exactly the same; capture the submitted bytes
// so the owner can verify the closed file, never infer durability from a name.
export function createIntakeJournalIo(native){
  const file=INTAKE_LOCAL.root+'/OWNED_PATHS.ndjson',chunks=[];
  let fd=null,opened=false,closed=false,unsafe=false,pending=null,identity=null,syncs=0,total=0,readUsed=false;
  const bad=()=>{unsafe=true;denied('JOURNAL_IO');};
  if(!native||types.isProxy(native))bad();
  const ops=Object.freeze(Object.fromEntries(['openSync','writeSync','fsyncSync','fstatSync','closeSync','lstatSync','readFileSync'].map(key=>{
    const d=Object.getOwnPropertyDescriptor(native,key);if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='function'||types.isProxy(d.value))bad();return[key,d.value];
  })));
  const current=()=>{for(const [key,fn]of Object.entries(ops))if(Object.getOwnPropertyDescriptor(native,key)?.value!==fn)bad();};
  const same=(a,b)=>a&&b&&a.dev===b.dev&&a.ino===b.ino;
  const io=Object.freeze({
    openSync(name,flags,mode){current();if(opened||name!==file||flags!=='wx'||mode!==0o600)bad();opened=true;
      fd=ops.openSync(name,flags,mode);if(!Number.isSafeInteger(fd)||fd<0)bad();return fd;},
    writeSync(handle,buffer){current();if(unsafe||closed||handle!==fd||fd===null||pending||!Buffer.isBuffer(buffer)||chunks.length>=5||total+buffer.length>131072)bad();
      const copy=Buffer.from(buffer);pending=copy;const wrote=ops.writeSync(handle,buffer);
      if(wrote!==copy.length||!buffer.equals(copy))bad();return wrote;},
    fsyncSync(handle){current();if(unsafe||closed||handle!==fd||!pending)bad();try{ops.fsyncSync(handle);}catch{bad();}
      chunks.push(pending);total+=pending.length;pending=null;syncs++;},
    closeSync(handle){if(closed||handle!==fd||fd===null)bad();const owned=fd;fd=null;closed=true;
      // Exact captured descriptor close remains possible even after drift; never
      // invoke a replacement filesystem method or close an unowned descriptor.
      const failures=[];
      try{current();identity=ops.fstatSync(owned);}catch{failures.push('IDENTITY');}
      try{ops.closeSync(owned);}catch{failures.push('DESCRIPTOR_CLOSE');}
      if(failures.length){unsafe=true;throw Object.assign(Error('P6_INTAKE_LOCAL_JOURNAL_CLOSE'),{phases:Object.freeze(failures)});}}
  });
  return Object.freeze({io,
    verifyClosed(){
      try{
      current();
      if(readUsed||unsafe||!opened||!closed||fd!==null||pending||syncs!==5||chunks.length!==5||!identity?.isFile()||
        !Number.isSafeInteger(identity.ino)||identity.ino<=0)bad();
      readUsed=true;
      const stat=ops.lstatSync(file);if(!stat.isFile()||stat.isSymbolicLink()||!same(identity,stat)||stat.size!==total)bad();
      const bytes=ops.readFileSync(file);if(!Buffer.isBuffer(bytes)||!bytes.equals(Buffer.concat(chunks)))bad();
      const after=ops.lstatSync(file);current();if(!same(identity,after)||after.size!==total||after.isSymbolicLink())bad();
      return Object.freeze({lines:5,bytes:total,sha256:digest(bytes),closed:true,exactReadback:true,
        nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
      }catch{bad();}
    }});
}
// Preserve the existing supervisor's pre-release stdin gate; no new receipt IPC
// protocol. Only the exact owned parent pipe can release this generated child.
function clientMainSource(scope,planHash){
  return `import process from 'node:process';
const scope=${JSON.stringify(scope)},planHash=${JSON.stringify(planHash)};
const deny=()=>Error('P6_INTAKE_CLIENT_LAUNCH_DENIED');
async function gate(){return await new Promise((resolve,reject)=>{
  let text='',timer;const clean=()=>{clearTimeout(timer);process.stdin.off('data',data);process.stdin.off('end',end);process.stdin.pause();};
  const end=()=>{clean();reject(deny());};
  const data=chunk=>{text+=chunk;if(Buffer.byteLength(text)>120){clean();reject(deny());}
    else if(text.includes('\\n')){clean();resolve(text);}};
  timer=setTimeout(end,15000);process.stdin.setEncoding('utf8');process.stdin.on('data',data);process.stdin.once('end',end);process.stdin.resume();
});}
async function main(){
  if(process.argv.length!==2||process.ppid!==scope.expectedParentProcessId||process.connected!==true)throw deny();
  const pid=process.pid,release=await gate();
  if(release!=='GO '+planHash+' '+pid+'\\n')throw deny();
  const owned=a=>a.nonce===scope.nonce&&a.startedAtMs===scope.startedAtMs&&a.processId===pid&&
    a.parentProcessId===scope.expectedParentProcessId&&process.pid===pid&&process.ppid===scope.expectedParentProcessId;
  process.stdin.destroy(); // Final one-use supervisor gate is consumed.
  const wrapper=await import('./client-native-wrapper.mjs');
  await wrapper.runDocumentServerClientNativeWrapper({expectedProcessId:pid,assertOwnedProcess:owned});
  const check=()=>{const d=wrapper.nativeWrapperDiagnostic();
    if(d.unsafe||!d.invoked||!d.writeAttempted||!d.writeAcknowledged||d.callbacks!==1||d.writePending)throw deny();};
  await new Promise(setImmediate);check();
  process.once('beforeExit',()=>{try{check();}catch{process.exitCode=1;}});
  process.exitCode=0;
}
main().catch(error=>{let label='UNCLASSIFIED';try{for(let i=0,e=error;e&&i<6;i++){const c=Object.getOwnPropertyDescriptor(e,'code'),m=Object.getOwnPropertyDescriptor(e,'message');if(c&&Object.hasOwn(c,'value')&&c.value==='functions/deadline-exceeded')label='SDK_DEADLINE';else if(c&&Object.hasOwn(c,'value')&&c.value==='functions/internal')label='SDK_INTERNAL';else if(c&&Object.hasOwn(c,'value')&&c.value==='functions/unavailable')label='SDK_UNAVAILABLE';else if(m&&Object.hasOwn(m,'value')&&m.value==='P6_DOCUMENT_CLIENT_INTAKE_FIXTURE_DENIED')label='FIXTURE_MISMATCH';const cause=Object.getOwnPropertyDescriptor(e,'cause');e=cause&&Object.hasOwn(cause,'value')?cause.value:null;}}catch{}process.stderr.write('P6_CLIENT_FAILURE|'+label+'\\n');process.exitCode=1;}); // Closed labels only, never error text.
`;
}
export function prepareIntakeLocalGenerated({startedAtMs,nonce,expectedParentProcessId,planSha256}){
  if(!/^[a-f0-9]{64}$/.test(planSha256))denied('PLAN_HASH');
  const factory=buildDocumentIntakeFactorySource(),network=prepareDocumentIntakeServerNetworkSource({startedAtMs});
  const client=prepareDocumentServerClientNativeWrapperSource({startedAtMs,nonce,expectedParentProcessId});
  const generated=new Set(Object.keys(factory.files)),external=new Set(),files={};
  for(const [name,original]of Object.entries(factory.files)){
    // Exact generated sibling identities stay shared. Original helper imports
    // resolve to their pinned repository files, never guessed/copied substitutes.
    files[name]=original.replace(/from (['"])(\.\.?\/[^'"]+)\1/g,(match,quote,spec)=>{
      if(generated.has(spec.slice(2))&&spec.startsWith('./'))return match;
      const resolved=normalize(path.win32.resolve(INTAKE_LOCAL.repo+'/tools',spec));
      if(!resolved.startsWith(INTAKE_LOCAL.repo+'/')||!resolved.endsWith('.mjs'))denied('GENERATED_IMPORT');
      external.add(resolved);return 'from '+JSON.stringify(pathToFileURL(resolved).href);
    });
  }
  Object.assign(files,client.files,{'server-network.mjs':network.source,
    'client-main.mjs':clientMainSource({startedAtMs,nonce,expectedParentProcessId},planSha256)});
  // Fixed diagnostic values only. No additional authority or network action.
  files['client-network.mjs']=files['client-network.mjs'].replace('let blocked=0,next=0','let firstFailure=null,blocked=0,next=0').replace('const deny=()=>{blocked++;throw error();};',"const deny=(reason='GUARD')=>{firstFailure??=reason;blocked++;throw error();};").replace("if(!active)return deny();let a=args;","if(!active)return deny('SOCKET_OUTSIDE_REQUEST');let a=args;").replace("}catch(cause){blocked++;throw error();}finally{active=false;}","}catch(cause){firstFailure??='FETCH_FAILED';blocked++;throw error();}finally{active=false;}").replace('({sent:next,active,blocked,closed,restored','({firstFailure,sent:next,active,blocked,closed,restored');
  files['client-entry.mjs']=files['client-entry.mjs'].replace('  const report=Object.freeze(',"  p.channel.stderr.write('P6_NETWORK_DIAGNOSTIC|'+JSON.stringify(guard?.diagnostic()??null)+'\\n');\n  const report=Object.freeze(");
  for(const name of Object.keys(files))files[name]=files[name].split('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-intake-runtime-r01').join(INTAKE_LOCAL.root);
  for(const [name,source]of Object.entries(files))if(!/^[a-z0-9.-]+\.mjs$/.test(name)||typeof source!=='string'||Buffer.byteLength(source)>262144)denied('GENERATED_FILE');
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({factoryEntry:factory.manifest.entry,
    generatedFiles:Object.freeze(Object.entries(files).map(([name,s])=>Object.freeze({name,bytes:Buffer.byteLength(s),sha256:digest(s)}))),
    externalHelpers:Object.freeze([...external].sort()),factory:factory.manifest,network:network.manifest,client:client.manifest,
    executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
// Same teardown rule as the retained local host: don't dismantle the service
// while its owned client may still issue requests. There is no delete operation.
export async function runIntakeLocalLifecycle(p){
  let backend,server,client,result,primary;
  try{
    await p.verify();backend=await p.startBackend();await p.admitBackend(backend);
    server=await p.startServer();client=await p.startClient(server);await p.admitClient(client);
    await p.releaseClient(client);result=await p.collectClient(client);await p.verify();
    await p.recheck();await p.validate(client);
  }catch(error){primary=error;}
  try{await p.quiesceClient(client);}catch{throw Error('P6_INTAKE_CLIENT_JOB_STOP_REQUIRED',{cause:primary});}
  const closure=[];
  try{await p.closeServer(server,client);}catch{closure.push('SERVER');}
  // Failed native termination keeps containment installed. The outer Job owns
  // the forced shutdown; do not pretend normal backend closure made it safe.
  if(closure.length)throw Object.assign(Error('P6_INTAKE_SERVER_JOB_STOP_REQUIRED'),{cause:primary,closure});
  try{if(backend)await p.closeBackend(backend);}catch{closure.push('BACKEND');}
  try{await p.proveStopped();}catch{closure.push('PROCESS');}
  if(primary||closure.length)throw Object.assign(Error('P6_INTAKE_HOST_FAILED'),{cause:primary,closure});
  return Object.freeze({client:result,cleanup:'NONE_RETAIN_ALL_EVIDENCE',nativeQualified:false,executionReady:false,
    ownershipCredit:false,cleanupReady:false,processShutdownProven:false});
}

