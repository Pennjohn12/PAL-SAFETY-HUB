// PREPARED ONLY. One future exact approved supervisor invocation; never a probe.
// Importing this module creates no SDK, credential, listener, backend or process.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import dgram from 'node:dgram';
import child from 'node:child_process';
import workers from 'node:worker_threads';
import Module,{syncBuiltinESMExports,isBuiltin} from 'node:module';
import {generateKeyPairSync,randomBytes} from 'node:crypto';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {JOURNEY_LOCAL_R09 as C,normalize,digest,requireJourneyLocalPlanR09,journeyFirestoreArgumentsR09,prepareJourneyLocalGeneratedR09,projectJourneyLifecycleEvidence} from './package6-document-journey-runtime-local-scope-r09.mjs';
import {prepareDocumentServerClientNativeSource} from './package6-document-server-client-native-source.mjs';
import {createDocumentIntakeHttpProviderBinding} from './package6-document-intake-runtime-http-providers.mjs';
import {createDocumentJourneyNativeLifecycle} from './package6-document-journey-native-lifecycle.mjs';
import {createDocumentJourneyR02Metrics} from './package6-document-journey-r02-metrics.mjs';
import {createDocumentJourneyNativeSourceIo} from './package6-document-journey-native-source-io.mjs';
import {measureDocumentJourneySourceBudget} from './package6-document-journey-source-budget-r08.mjs';
import {flushSuccessfulCompletion} from './package6-document-journey-exit-r09-helper.mjs';
const fail=reason=>{throw Error('P6_JOURNEY_HOST_'+reason);};
function plainFile(name){
  for(let part=path.resolve(name);;part=path.dirname(part)){
    if(fs.lstatSync(part).isSymbolicLink())fail('REPARSE');if(path.dirname(part)===part)break;
  }
  const stat=fs.lstatSync(name);if(!stat.isFile())fail('FILE');return stat;
}
function verifyFile(pin){const s=plainFile(pin.path);if(s.size!==pin.bytes||digest(fs.readFileSync(pin.path))!==pin.sha256)fail('PIN');}
function writeNew(name,value){
  const fd=fs.openSync(name,'wx',0o600);try{const b=Buffer.from(value);if(fs.writeSync(fd,b)!==b.length)fail('SHORT_WRITE');fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
}
async function deadline(promise,ms,label){let timer;try{return await Promise.race([promise,new Promise((_,reject)=>{
  timer=setTimeout(()=>reject(Error('P6_JOURNEY_HOST_'+label)),ms);})]);}finally{clearTimeout(timer);}}
function supervisorLine(){return new Promise((resolve,reject)=>{
  let text='';const clean=()=>{process.stdin.off('data',data);process.stdin.off('end',end);process.stdin.pause();};
  const end=()=>{clean();reject(Error('P6_JOURNEY_HOST_SUPERVISOR_EOF'));};
  const data=chunk=>{text+=chunk;if(Buffer.byteLength(text)>120){clean();reject(Error('P6_JOURNEY_HOST_HANDSHAKE_CAP'));}
    else if(text.includes('\n')){clean();resolve(text);}};
  process.stdin.setEncoding('utf8');process.stdin.on('data',data);process.stdin.on('end',end);process.stdin.resume();
});}
export async function main(){
 // No default execution. The exact supervisor-approved environment, immutable
 // plan hash, executable/workspace identity and private GO pipe are required.
 if(process.argv.length!==4||process.env.PAL_APPROVED_P6_DOCUMENT_JOURNEY!=='CONTROL_ROOM_ONE_RUN')fail('APPROVAL');
 const [planPath,planHash]=process.argv.slice(2);plainFile(planPath);const bytes=fs.readFileSync(planPath);
 if(bytes.length>8388608||digest(bytes)!==planHash)fail('PLAN_HASH');
 const plan=requireJourneyLocalPlanR09(JSON.parse(bytes));
 if(normalize(process.execPath)!==plan.node||normalize(process.cwd())!==C.root||normalize(os.tmpdir())!==C.root+'/temp')fail('ENV');
 if(await deadline(supervisorLine(),10000,'GO_TIMEOUT')!==`GO ${planHash}\n`)fail('GO');
 const startedAtMs=Date.now(),verify=()=>{for(const pin of plan.files)verifyFile(pin);};verify();
 const prepared=prepareJourneyLocalGeneratedR09({startedAtMs}),pinned=new Set(plan.files.map(p=>p.path)),generatedPins=[];
 const expected=plan.sourceEvidence?.generatedFiles;
 if(!expected||JSON.stringify(expected.files)!==JSON.stringify(prepared.manifest.generatedFiles)||expected.count!==prepared.manifest.generatedFiles.length||
  JSON.stringify(expected.externalHelpers)!==JSON.stringify(prepared.manifest.externalHelpers)||expected.factoryEntry!==prepared.manifest.factoryEntry||expected.nativeClientEntry!==prepared.manifest.nativeClientEntry||expected.networkEntry!==prepared.manifest.networkEntry)fail('GENERATED_PLAN_MISMATCH');
 for(const helper of prepared.manifest.externalHelpers)if(!pinned.has(helper))fail('GENERATED_HELPER_PIN');
 for(const [name,source]of Object.entries(prepared.files)){
  const target=C.root+'/candidate/'+name;writeNew(target,source);generatedPins.push({path:target,bytes:Buffer.byteLength(source),sha256:digest(source)});
 }
 writeNew(C.root+'/candidate/firestore.p6.rules',plan.rules.firestore);
 writeNew(C.root+'/generated-manifest.json',JSON.stringify({startedAtMs,hostPid:process.pid,files:generatedPins,source:prepared.manifest})+'\n');
 const verifyGenerated=()=>{verify();for(const pin of generatedPins)verifyFile(pin);if(digest(fs.readFileSync(C.root+'/candidate/firestore.p6.rules'))!==C.firestoreRules)fail('RULES');};
 const factories=(await import(pathToFileURL(C.root+'/candidate/'+prepared.manifest.factoryEntry).href)).createDocumentJourneyNativeFactories();
 const {installDocumentJourneyNativeNetworkGuard}=await import(pathToFileURL(C.root+'/candidate/'+prepared.manifest.networkEntry).href);
 const {createDocumentJourneyNativeRuntime}=await import(pathToFileURL(C.root+'/candidate/'+prepared.manifest.nativeClientEntry).href);
 const {createDocumentJourneyActorIo}=await import(pathToFileURL(C.root+'/candidate/package6-document-journey-actor-io.mjs').href);
 const {createDocumentJourneyJournalIo}=await import(pathToFileURL(C.root+'/candidate/package6-document-journey-native-journal-io.mjs').href);
 const {createDocumentJourneyModeledPorts,runDocumentJourneyDirectHandlers}=await import(pathToFileURL(C.root+'/candidate/package6-document-journey-native-direct-runner.mjs').href);
 const owner='p6document-'+randomBytes(16).toString('hex');
 const flowPlan=factories.preparePlan({owner,sourceBucket:'synthetic-source-bucket',scanBucket:'synthetic-scan-bucket'});
 const modeled=await createDocumentJourneyModeledPorts({intakeId:flowPlan.intakeId});if(modeled.fixture.intakeId!==flowPlan.intakeId)fail('INTAKE_IDENTITY');
 const nativeSource=prepareDocumentServerClientNativeSource();verifyGenerated();
 const nativeSpawn=child.spawn,nativeConnect=net.connect;let backend,network,native,actorIo,seedIo,journeyIo,backendStarted=false,unsafe=false,backendClosed=false;
 let rejectFatal;const fatal=new Promise((_,reject)=>{rejectFatal=reject;});fatal.catch(()=>{});
 const poison=reason=>{unsafe=true;rejectFatal(Error('P6_JOURNEY_HOST_'+reason));};
 const active=()=>{if(unsafe||Date.now()<startedAtMs||Date.now()>=startedAtMs+C.hostMs)fail('SCOPE');return true;};
 const capture=(stream,name)=>{let total=0;stream.on('data',chunk=>{total+=chunk.length;if(total>C.streamBytes){poison('OUTPUT_CAP');return;}try{fs.appendFileSync(C.root+'/'+name,chunk);}catch{poison('OUTPUT_WRITE');}});stream.once('error',()=>poison('PIPE'));};
 async function waitPort(port){const until=Math.min(startedAtMs+C.hostMs,Date.now()+30000);while(Date.now()<until){active();const ready=await new Promise(resolve=>{
  const socket=Reflect.apply(nativeConnect,net,[{host:C.host,port}]);let done=false;const finish=v=>{if(done)return;done=true;socket.once('close',()=>resolve(v));socket.destroy();};
  socket.setTimeout(200);socket.once('connect',()=>finish(true));socket.once('error',()=>finish(false));socket.once('timeout',()=>finish(false));
 });if(ready)return;await new Promise(r=>setTimeout(r,100));}fail('BACKEND_READINESS');}
 async function permission(marker,line,payload){active();const waiting=supervisorLine();writeNew(C.root+'/'+marker,JSON.stringify(payload)+'\n');if(await deadline(waiting,15000,'SUPERVISOR_TIMEOUT')!==line)fail('SUPERVISOR_REPLY');active();}
 let journalReadback,resultActorReadback,metrics,metricsFd=null,requestedPhase='START',sourceVerifier,sourceBudget=null,sourceBudgetUsed=false;
 const reportPhase=value=>{
  requestedPhase=value;
  if(value==='RUNTIME_PREPARE'){
   if(sourceBudgetUsed||typeof sourceVerifier!=='function')fail('SOURCE_BUDGET_ORDER');sourceBudgetUsed=true;
   sourceBudget=measureDocumentJourneySourceBudget({assertCurrent:sourceVerifier,nowNs:process.hrtime.bigint,
    remainingMs:Math.max(0,C.hostMs-(Date.now()-startedAtMs))});
   if(!sourceBudget.canAttemptJourney)fail('SOURCE_BUDGET_NO_WRITE');
  }
 };
 const emitMetrics=text=>{if(metricsFd===null)metricsFd=fs.openSync(C.root+'/source-metrics.ndjson','wx',0o600);const b=Buffer.from(text);if(fs.writeSync(metricsFd,b)!==b.length)throw Error('P6_METRICS_SHORT_WRITE');fs.fsyncSync(metricsFd);};
 const lifecycle=createDocumentJourneyNativeLifecycle({
  verifySources:async()=>{active();verifyGenerated();},
  startBackend:async()=>{active();if(backendStarted)fail('BACKEND_RETRY');backendStarted=true;
   backend=Reflect.apply(nativeSpawn,child,[plan.java,journeyFirestoreArgumentsR09(plan),{shell:false,windowsHide:true,cwd:C.root,env:process.env,stdio:['ignore','pipe','pipe']}]);
   backend.once('error',()=>poison('BACKEND_ERROR'));backend.once('close',()=>{backendClosed=true;});
   fs.appendFileSync(C.root+'/children.jsonl',JSON.stringify({label:'firestore',pid:backend.pid,spawnfile:backend.spawnfile,spawnargs:backend.spawnargs,startedAt:new Date().toISOString()})+'\n');
   capture(backend.stdout,'firestore.stdout');capture(backend.stderr,'firestore.stderr');return backend;
  },
  admitBackend:async()=>{await waitPort(8095);await waitPort(8096);await waitPort(9152);await permission('engines-ready.json',`READY ${planHash}\n`,{hostPid:process.pid,ports:[8095,8096,9152]});return {admitted:true};},
  startNative:async()=>{active();network=installDocumentJourneyNativeNetworkGuard({ports:{net,tls,dns,dnsPromises,dgram,child,workers,global:globalThis,sync:syncBuiltinESMExports}});
   const scope=()=>{active();if(network.assertCurrent()!==true)fail('NETWORK');return true;};
   metrics=createDocumentJourneyR02Metrics({native:createDocumentJourneyNativeSourceIo({nativeFs:fs}).io,nowNs:process.hrtime.bigint,phase:()=>requestedPhase,emit:emitMetrics});
   const binding=nativeSource.createServerSourceBinding({moduleApi:Module,io:metrics.io,builtin:isBuiltin});
   sourceVerifier=()=>binding.loader.assertCurrent();
   const providers=createDocumentIntakeHttpProviderBinding({moduleApi:Module,loader:binding.loader,serverEntries:nativeSource.manifest.serverEntries});
   const {privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
   const credential=Object.freeze({client_email:'synthetic-firestore-host@example.invalid',private_key:privateKey.export({type:'pkcs8',format:'pem'})});
   actorIo=createDocumentJourneyActorIo(fs);seedIo=createDocumentJourneyJournalIo(fs,{kind:'seed'});journeyIo=createDocumentJourneyJournalIo(fs,{kind:'journey'});
   native=createDocumentJourneyNativeRuntime({loader:binding.loader,providers,credential,startedAtMs,env:process.env,plan:flowPlan,seedIo:seedIo.io,journeyIo:journeyIo.io,actorIo,
    routeDependencies:modeled.routeDependencies,officeUid:modeled.officeUid,adminUid:modeled.adminUid,employeeUid:modeled.employeeUid,capabilityToken:modeled.capabilityToken,factories,assertScope:scope,now:Date.now,report:reportPhase});
   await native.prepare();scope();return native;
  },
  runFlow:async()=>{const r=await runDocumentJourneyDirectHandlers({runtime:native,plan:flowPlan,fixture:modeled.fixture,scannerModelSession:modeled.scannerModelSession,loadDocumentHost:modeled.loadDocumentHost,assertScope:active,reportPhase});resultActorReadback=r.result.actorJournal;return r;},
  recheckBackend:async()=>{verifyGenerated();await permission('journey-complete.json',`RECHECK ${planHash}\n`,{hostPid:process.pid,journeyComplete:true});},
  closeNative:async()=>{
   reportPhase('CLOSING');let failure;try{if(native)await native.close();}catch(e){failure=e;}
   // If termination is uncertain, leave containment AND descriptors intact for
   // the owned Job to stop together, not a retry or alternate teardown.
   const d=native?.diagnostic();if(d&&(!d.closed||d.used&&!d.terminated))fail('NATIVE_CLOSURE_UNPROVEN');
   for(const io of [seedIo,journeyIo])if(io)try{io.close();}catch(e){failure??=e;}
   if(actorIo)try{actorIo.writer.close();}catch(e){failure??=e;}
   if(network){for(let i=0;i<50&&network.diagnostic().openSockets;i++)await new Promise(r=>setTimeout(r,20));
    if(network.assertComplete()!==true)fail('NETWORK_DRAIN');network.close();}
   reportPhase('CLOSED');metrics?.close();if(metricsFd!==null){try{fs.closeSync(metricsFd);}catch{ /* Reporting never replaces the native result. */ }metricsFd=null;}
   if(failure)throw failure;
   journalReadback={seed:seedIo.verifyClosed(),journey:journeyIo.verifyClosed(),actor:resultActorReadback};
   return {closed:true};
  },
  verifyNativeStopped:async()=>{const d=native.diagnostic();if(!d.terminated||!d.closed||!network.diagnostic().restored)fail('NATIVE_STOP');return {stopped:true,drained:true};},
  closeBackend:async handle=>{if(!backendClosed)await deadline(new Promise((resolve,reject)=>{handle.once('close',resolve);if(!handle.kill('SIGTERM'))reject(Error('P6_JOURNEY_BACKEND_STOP'));}),10000,'BACKEND_STOP_TIMEOUT');return {closed:true};},
  proveStopped:async()=>{if(!backendClosed||backend.exitCode===null&&backend.signalCode===null)fail('BACKEND_REMAINS');return {stopped:true};}
 });
 const result=await deadline(Promise.race([fatal,lifecycle.run()]),C.hostMs,'HOST_TIMEOUT');
 writeNew(C.root+'/host-result.json',JSON.stringify({result:projectJourneyLifecycleEvidence(result),journalReadback,sourceBudget,lifecycle:projectJourneyLifecycleEvidence(lifecycle.diagnostic()),native:native?.diagnostic(),network:network?.diagnostic(),metrics:metrics?.diagnostic(),processShutdownProven:false})+'\n');
 if(!result.ok||result.jobStopRequired)fail('LIFECYCLE');
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))main().then(()=>flushSuccessfulCompletion({write:process.stdout.write.bind(process.stdout),exit:process.exit.bind(process),schedule:setTimeout,cancel:clearTimeout}),()=>{process.stderr.write('P6_JOURNEY_HOST_FAILED|EVIDENCE_RETAINED\n');process.exitCode=1;});
