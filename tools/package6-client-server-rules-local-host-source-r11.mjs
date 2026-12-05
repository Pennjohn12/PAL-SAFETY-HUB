// Source-only policy and injected lifecycle. No SDK, network or child-process imports.
import {createHash} from 'node:crypto';
export const LOCAL_RULES = Object.freeze({
  project:'demo-pal-p6-same-version-r01',
  root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-same-version-rules-r11',
  repo:'C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB',
  host:'127.0.0.1',firestore:8097,webchannel:8098,websocket:9151,storage:9201,
  matrixMs:195000,hostMs:210000,supervisorMs:240000,streamBytes:2097152,
  version:'65bf956f85869cbe147732813785cc95e2a3a46f1724d68c12f0a6ede29854df',
  firestoreRules:'56ec6b98364b77b0b81faf0c5a3e7057fc0b975cb6e7a76cbf1b6c26d68a78f3',
  storageRules:'d9aa53c6340b39778f0f8f386c06df2b5c9b77adb853faedc17cfacf46ee665f'
});
export const digest = value => createHash('sha256').update(value).digest('hex');
export const normalize = value => String(value).replaceAll('\\','/');
// Reviewed static ESM closure of this host and the separate matrix wrapper.
// Data/source-builder inputs additionally enforce their own embedded pins.
export const LOCAL_SOURCE_FILES=Object.freeze([
  'tests/rules-affected-keys-fixture-ownership.mjs',
  'tools/package6-client-server-rules-matrix-r11.mjs',
  'tests/security-emulator/package6-client-server-rules-r11.emulator.test.mjs',
  'tests/security-emulator/package6-sensitive-separation-rules-matrix.mjs',
  ...['client-server-rules-compatibility-r08','client-server-rules-compatibility','client-server-rules-local-host-source-r11','client-server-rules-local-host-r11',
    'client-server-rules-network-r07','client-server-rules-run-proposal','client-server-rules-sdk',
    'document-initiation-source','document-server-source','payroll-flow-candidate','payroll-flow-source',
    'public-intake-update-source','public-intake-view-source','sensitive-separation-candidate',
    'upload-finalizer-runtime-source','upload-finalizer-source','upload-initiation-source',
    'upload-receipt-candidate','upload-scan-queue-source','vault-auth-candidate','vault-routes-source'].map(name=>'tools/package6-'+name+'.mjs'),
  'tools/package8-legacy-backend-source.mjs','tools/package8-legacy-incident-candidate.mjs'
]);
const stop = reason => {throw Error('P6_LOCAL_'+reason);};
export function requireLocalPlan(plan) {
  if(plan?.immediatePriorAttempt?.state!=='APPROVED_CONSUMED_STORAGE_DEADLINE_NO_RETRY_CLEANUP_UNCONFIRMED'
    ||plan.immediatePriorAttempt.consumedInvocations!==1||plan.immediatePriorAttempt.cleanupConfirmed!==false
    ||plan.immediatePriorAttempt.planSha256!=='2bd06c8e87ddf4936c08adb76b1adf903fcd04d17a249a0a8eda90cfa29acfde'
    ||plan.immediatePriorAttempt.receipt?.sha256!=='c3e80f7336a15e768d90a8f1d4c39a4a4c7a8bd4a9c60f0e7cadc9f4335708c3'
    ||JSON.stringify(plan.matrixBudget)!==JSON.stringify({workMs:150000,testMs:185000,hostMatrixMs:195000}))stop('R11_BUDGET_AND_PRIOR_RESULT');
  if(plan?.executionAttempt!=='paired-synthetic-r11'||plan.executionPhase!=='STORAGE_AND_ORDINARY_WORKFLOWS_ONLY'
    ||plan.retainedFirestoreCases!==258||plan.priorAttempt?.consumedInvocations!==1
    ||plan.priorAttempt.planSha256!=='f78173039a44b36df480f9e7cbf09a26a61aa2be80cde1b6024951e5e8d78564'
    ||plan.priorAttempt.state!=='APPROVED_CONSUMED_MATRIX_FAILED_AFTER_FIRESTORE_CASES_NO_RETRY')stop('RETAINED_RESULT_SCOPE');
  if(plan?.sdkAcquisition?.sourceVersion!=='e96b265e1c1398b75c33ae71bcf6099910d03cf6ed48f57aeb3b9b953b0e4903'
    ||plan.sdkAcquisition.currentRuntimeSourceVersion!==LOCAL_RULES.version||plan.sdkAcquisition.unchanged!==true)stop('SDK_ACQUISITION_IDENTITY');
  if(!plan || plan.schemaVersion!==1 || plan.project!==LOCAL_RULES.project || plan.root!==LOCAL_RULES.root
    || plan.version!==LOCAL_RULES.version || plan.matrixMs!==195000 || plan.supervisorMs!==240000
    || JSON.stringify(plan.ports)!==JSON.stringify({firestore:8097,webchannel:8098,websocket:9151,storage:9201})) stop('PLAN');
  if(plan.matrix!==LOCAL_RULES.repo+'/tests/security-emulator/package6-client-server-rules-r11.emulator.test.mjs') stop('MATRIX');
  if(!Array.isArray(plan.files)||plan.files.length<6||plan.files.length>20000) stop('FILES');
  const seen=new Set();
  for(const file of plan.files){
    if(typeof file.path!=='string'||!/^C:\//.test(file.path)||normalize(file.path)!==file.path||file.path.includes('/../')
      ||file.path.includes('/./')||seen.has(file.path.toLowerCase())||!Number.isSafeInteger(file.bytes)||file.bytes<0
      ||!/^[a-f0-9]{64}$/.test(file.sha256))stop('FILE_PIN');
    seen.add(file.path.toLowerCase());
  }
  for(const key of ['node','java','firestoreJar','storageJar','cliEntry','registryEntry','matrix']){
    if(!plan.files.some(file=>file.path===plan[key]))stop('REQUIRED_PIN');
  }
  for(const name of LOCAL_SOURCE_FILES){
    if(!plan.files.some(file=>file.path===LOCAL_RULES.repo+'/'+name))stop('LOCAL_SOURCE_PIN');
  }
  if(plan.cliEntry!=='C:/Users/JVPAN/.cache/firebase/tools/lib/node_modules/firebase-tools/lib/emulator/storage/index.js'
    ||plan.registryEntry!=='C:/Users/JVPAN/.cache/firebase/tools/lib/node_modules/firebase-tools/lib/emulator/registry.js')stop('CLI_ENTRY');
  if(typeof plan.rules?.firestore!=='string'||typeof plan.rules?.storage!=='string'
    ||digest(plan.rules.firestore)!==LOCAL_RULES.firestoreRules||digest(plan.rules.storage)!==LOCAL_RULES.storageRules)stop('RULES');
  return plan;
}
export function firestoreArguments(plan){return ['-Duser.language=en','-Djava.net.preferIPv4Stack=true','-jar',plan.firestoreJar,
  '--host','127.0.0.1','--port','8097','--webchannel_port','8098','--websocket_port','9151',
  '--project_id',LOCAL_RULES.project,'--single_project_mode','true','--rules',LOCAL_RULES.root+'/candidate/firestore.p6.rules'];}
export function storageArguments(plan){return ['-Duser.language=en','-jar',plan.storageJar,'serve'];}
export function matrixArguments(plan){return ['--test','--test-concurrency=1',plan.matrix];}
export function allowedChild(plan,binary,args){
  const executable=normalize(binary);
  return executable===plan.java&&(JSON.stringify(args)===JSON.stringify(firestoreArguments(plan))||JSON.stringify(args)===JSON.stringify(storageArguments(plan)))
    ||executable===plan.node&&JSON.stringify(args)===JSON.stringify(matrixArguments(plan));
}
// Node HTTP Agent explicitly sets path:null for TCP. Null names no pipe and
// must not be confused with a nonempty/empty string path or a supplied fd.
// The original fixed literal host/ports remain the only network authority.
export function allowedConnect(options){return options&&(options.path===undefined||options.path===null)&&options.fd===undefined
  &&options.host==='127.0.0.1'&&[8097,8098,9151,9201].includes(Number(options.port));}
export function allowedListen(options){return options&&options.path===undefined&&options.fd===undefined
  &&options.host==='127.0.0.1'&&Number(options.port)===9201;}
export function literalLoopbackLookup(host,options,callback){
  if(host!=='127.0.0.1')stop('DNS_DENIED');
  if(typeof options==='function'){callback=options;options={};}
  if(typeof callback!=='function')stop('DNS_DENIED');
  if(options?.all)queueMicrotask(()=>callback(null,[{address:host,family:4}]));
  else queueMicrotask(()=>callback(null,host,4));
}
export async function literalLoopbackLookupPromise(host,options){
  if(host!=='127.0.0.1')stop('DNS_DENIED');
  return options?.all?[{address:host,family:4}]:{address:host,family:4};
}
export function registerOwnedStorage(registry,instance){
  if(registry.get('storage')!==undefined)stop('STORAGE_REGISTRY_OCCUPIED');
  const info=instance.getInfo();
  if(info.name!=='storage'||info.host!==LOCAL_RULES.host||info.port!==LOCAL_RULES.storage)stop('STORAGE_REGISTRY_INFO');
  registry.set('storage',instance);
  assertPairedRegistry(registry,instance);
}
export function assertPairedRegistry(registry,instance){
  if(registry.get('storage')!==instance||JSON.stringify(registry.listRunning().sort())!==JSON.stringify(['firestore','storage']))stop('REGISTRY_IDENTITY');
  for(const [name,port]of [['firestore',8097],['storage',9201]]){
    const info=registry.getInfo(name);
    if(info?.name!==name||info.host!==LOCAL_RULES.host||info.port!==port||registry.url(name).href!==`http://127.0.0.1:${port}/`)stop('REGISTRY_ENDPOINT');
  }
}
export function clearOwnedStorage(registry,instance){
  if(registry.get('storage')!==instance)stop('STORAGE_REGISTRY_OWNERSHIP_LOST');
  registry.clear('storage');
}
export async function runPairedLifecycle(ports){
  let storage,firestore,result,failure;
  try {
    await ports.verify();
    firestore=await ports.startFirestore();
    await ports.readyFirestore(firestore);
    storage=await ports.createStorage();
    await ports.startStorage(storage);
    await ports.readyStorage(storage);
    await ports.verify();
    result=await ports.matrix();
    if(result!==0)throw Error('P6_LOCAL_MATRIX_FAILED');
    await ports.postMatrix();
  } catch(error){failure=error;}
  // Never tear engines down while the owned test can still issue requests.
  // On uncertain matrix stop, leave engines to the supervisor's whole-Job stop.
  try{await ports.quiesceMatrix();}catch(error){throw Error('P6_LOCAL_MATRIX_STOP_UNCERTAIN',{cause:error});}
  // Do not call Storage.stop(): upstream recursively deletes all persistence.
  // Attempt every exact close even if one fails; uncertainty never becomes PASS.
  const failures=[];
  for(const [name,resource] of [['closeStorage',storage],['closeFirestore',firestore]]){
    if(resource)try{await ports[name](resource);}catch(error){failures.push(error.message);}
  }
  try{await ports.proveStopped();}catch(error){failures.push(error.message);}
  if(failures.length)throw Error('P6_LOCAL_SHUTDOWN_UNCERTAIN:'+failures.join(','));
  if(failure)throw failure;
  return {matrixExitCode:result,persistence:'RETAINED',runtimeAcceptance:'LOCAL_SYNTHETIC_ONLY'};
}
