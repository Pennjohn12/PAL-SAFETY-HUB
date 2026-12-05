// Startup-only successor preparation. No SDK, socket, process or file writes on import.
import {types} from 'node:util';
import {INTAKE_LOCAL as OLD,digest,normalize,prepareIntakeLocalGenerated,createIntakeJournalIo} from './package6-document-intake-runtime-local-scope.mjs';
export {digest,normalize};
export const STARTUP=Object.freeze({...OLD,root:OLD.root.replace(/r01$/,'r04'),hostMs:180000,closeMs:30000,
  attempt:'document-intake-startup-r04',runner:'tools/package6-document-intake-startup-run-r04.ps1'});
const stages=Object.freeze(['VERIFY','GENERATE','BACKEND_START','BACKEND_ADMIT','SERVER_START','LOADER_INSTALL',
  'LOADER_COLLECT','PROVIDERS_PREPARE','CLIENT_CONSTRUCT','RUNTIME_PREPARE','FACTORIES_PREPARE','JOURNAL_CREATE',
  'HOOKS_INSTALL','ABSENCE_READ','ABSENCE_CONFIRMED','SEED_COMMIT','SEED_COMPLETE','SERVER_READY','EXPECTED_FAILURE',
  'SERVER_CLOSE','BACKEND_CLOSE','STOPPED','FAILED']);
const denied=code=>Error('P6_INTAKE_STARTUP_'+code);
export function createStartupReporter({write,now,startedAtMs}){
  if(typeof write!=='function'||typeof now!=='function'||!Number.isSafeInteger(startedAtMs))throw denied('REPORT_PORTS');
  let sequence=0,last=null,terminal=false;
  return Object.freeze({
    report(stage){
      if(terminal||!stages.includes(stage)||sequence>=48)throw denied('REPORT_SCOPE');
      const elapsedMs=now()-startedAtMs;if(!Number.isSafeInteger(elapsedMs)||elapsedMs<0||elapsedMs>240000)throw denied('REPORT_TIME');
      const row=Object.freeze({sequence:++sequence,stage,elapsedMs});
      // Fixed fields only. Never accept error messages, stack, bodies, keys or tokens.
      write(JSON.stringify(row)+'\n');last=row;if(stage==='FAILED'||stage==='STOPPED')terminal=true;return row;
    },snapshot:()=>last
  });
}
export function summarizeStartupFailure(error){
  if(!error||types.isProxy(error))return 'UNCLASSIFIED';
  const d=Object.getOwnPropertyDescriptor(error,'message');
  if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='string')return 'UNCLASSIFIED';
  // Closed code vocabulary. Arbitrary SDK or application messages are not copied.
  const known=['P6_INTAKE_STARTUP_WORK_TIMEOUT','P6_INTAKE_STARTUP_CLOSE_TIMEOUT','P6_INTAKE_STARTUP_EXPECTED_PROBE',
    'P6_INTAKE_SERVER_BOOTSTRAP_DENIED','P6_INTAKE_NATIVE_CLIENT_DENIED','P6_INTAKE_RUNTIME_DENIED',
    'P6_INTAKE_TRANSPORT_DENIED','P6_INTAKE_HTTP_PROVIDER_DENIED','P6_DOCUMENT_FIRESTORE_LOADER_DENIED'];
  return known.includes(d.value)?d.value:'UNCLASSIFIED';
}
export async function runStartupLifecycle(p){
  let backend,primary=null,ready=false,expected=false;const closure=[];
  const report=p.report;
  try{
    report('VERIFY');await p.verify();report('BACKEND_START');backend=await p.startBackend();
    report('BACKEND_ADMIT');await p.admitBackend();report('SERVER_START');await p.startServer();
    report('SERVER_READY');await p.admitServer();ready=true;
    // Deliberate, fixed local failure AFTER independently admitted startup.
    // It never invokes an application request, SDK retry, update or deletion.
    report('EXPECTED_FAILURE');expected=true;throw denied('EXPECTED_PROBE');
  }catch(error){primary=error;}
  try{report('SERVER_CLOSE');await p.closeServer();}catch{closure.push('SERVER');}
  // A still-pending native operation keeps its containment; only the outer Job
  // may then stop it. Never call an arbitrary backend or fabricate a clean close.
  if(!closure.length)try{report('BACKEND_CLOSE');if(backend)await p.closeBackend(backend);}catch{closure.push('BACKEND');}
  if(!closure.length)try{await p.proveStopped();}catch{closure.push('PROCESS');}
  const outcome=Object.freeze({startupReady:ready,expectedFailureReported:expected,
    primary:summarizeStartupFailure(primary),closure:Object.freeze(closure),
    passed:ready&&expected&&summarizeStartupFailure(primary)==='P6_INTAKE_STARTUP_EXPECTED_PROBE'&&!closure.length,
    fullMatrixRun:false,nativeQualified:false,processShutdownProven:false,cleanup:'NONE_RETAIN_ALL_EVIDENCE'});
  report(outcome.passed?'STOPPED':'FAILED');return outcome;
}
export function startupGenerated(input){
  const original=prepareIntakeLocalGenerated(input),files={};
  for(const [name,source]of Object.entries(original.files)){
    if(!name.startsWith('package6-')&&name!=='server-network.mjs')continue;
    files[name]=source.split(OLD.root).join(STARTUP.root);
  }
  if(Object.keys(files).length!==9)throw denied('GENERATED_SCOPE');
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({...original.manifest,
    generatedFiles:Object.freeze(Object.entries(files).map(([name,s])=>({name,bytes:Buffer.byteLength(s),sha256:digest(s)}))),
    client:null,clientExecuted:false})});
}
// Reuse the original exact descriptor/identity/content verifier, specializing
// only the new root and the startup's header + one planned/observed commit.
export function startupJournal(native){
  const source=createIntakeJournalIo.toString().replaceAll('INTAKE_LOCAL.root','STARTUP.root')
    .replaceAll('syncs!==5','syncs!==3').replaceAll('chunks.length!==5','chunks.length!==3')
    .replaceAll('chunks.length>=5','chunks.length>=3').replace('lines:5','lines:3');
  const denied=reason=>{throw Error('P6_INTAKE_LOCAL_'+reason);};
  return new Function('native','STARTUP','types','denied','digest','return ('+source+')(native);')
    (native,STARTUP,types,denied,digest);
}
export function requireStartupPlan(plan){
  if(plan?.schemaVersion!==1||plan.executionAttempt!==STARTUP.attempt||plan.executionSupervisor!==STARTUP.runner||
    plan.root!==STARTUP.root||plan.project!==STARTUP.project||plan.backend!==STARTUP.backend||plan.version!==STARTUP.version||
    plan.executionContext?.executor!=='JR'||
    plan.hostMs!==180000||plan.supervisorMs!==240000||plan.closeMs!==30000||plan.cleanup!=='NONE_RETAIN_ALL_EVIDENCE'||
    JSON.stringify(plan.fixture)!==JSON.stringify({records:3,creates:3,updates:0,commits:1,cases:0,journalLines:3,objects:0,deletes:0})||
    !Array.isArray(plan.files)||plan.files.length<20||plan.files.length>20000)throw denied('PLAN');
  const seen=new Set();for(const p of plan.files){if(typeof p.path!=='string'||!p.path.startsWith('C:/')||p.path.includes('\\')||
    p.path.split('/').some(x=>x==='.'||x==='..')||seen.has(p.path.toLowerCase())||!Number.isSafeInteger(p.bytes)||p.bytes<0||
    !/^[a-f0-9]{64}$/.test(p.sha256))throw denied('PIN');seen.add(p.path.toLowerCase());}
  return plan;
}
