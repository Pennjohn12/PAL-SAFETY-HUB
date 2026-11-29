// One explicitly approved startup-only attempt. Importing this file starts nothing.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import http from 'node:http';
import tls from 'node:tls';
import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import dgram from 'node:dgram';
import child from 'node:child_process';
import workers from 'node:worker_threads';
import Module,{syncBuiltinESMExports,isBuiltin} from 'node:module';
import {generateKeyPairSync,randomBytes} from 'node:crypto';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {STARTUP as C,digest,normalize,requireStartupPlan,startupGenerated,startupJournal,
  createStartupReporter,runStartupLifecycle,summarizeStartupFailure} from './package6-document-intake-startup-r05.mjs';
import {prepareDocumentServerClientNativeSource} from './package6-document-server-client-native-source.mjs';
import {buildDocumentInitiationSource} from './package6-document-initiation-source.mjs';
import {createDocumentIntakeServerBootstrap} from './package6-document-intake-runtime-server-bootstrap.mjs';
import {intakeSourceIo,verifyStartupAliases} from './package6-document-intake-startup-source-io-r04.mjs';
const fail=reason=>{throw Error('P6_INTAKE_STARTUP_'+reason);};
function plainFile(name){for(let p=path.resolve(name);;p=path.dirname(p)){
  if(fs.lstatSync(p).isSymbolicLink())fail('REPARSE');if(path.dirname(p)===p)break;
}const s=fs.lstatSync(name);if(!s.isFile())fail('FILE');return s;}
function verifyFile(pin){const s=plainFile(pin.path);if(s.size!==pin.bytes||digest(fs.readFileSync(pin.path))!==pin.sha256)fail('PIN');}
function writeNew(name,value){const fd=fs.openSync(name,'wx',0o600);try{
  const b=Buffer.from(value);if(fs.writeSync(fd,b)!==b.length)fail('SHORT_WRITE');fs.fsyncSync(fd);
}finally{fs.closeSync(fd);}}
async function deadline(promise,ms,label,onTimeout=()=>{}){let timer;try{return await Promise.race([promise,new Promise((_,reject)=>{
  timer=setTimeout(()=>{onTimeout();reject(Error('P6_INTAKE_STARTUP_'+label));},ms);
})]);}finally{clearTimeout(timer);}}
function supervisorLine(){return new Promise((resolve,reject)=>{
  let text='';const clean=()=>{process.stdin.off('data',data);process.stdin.off('end',end);process.stdin.pause();};
  const end=()=>{clean();reject(Error('P6_INTAKE_STARTUP_SUPERVISOR_EOF'));};
  const data=chunk=>{text+=chunk;if(Buffer.byteLength(text)>120){clean();reject(Error('P6_INTAKE_STARTUP_HANDSHAKE_CAP'));}
    else if(text.includes('\n')){clean();resolve(text);}};
  process.stdin.setEncoding('utf8');process.stdin.on('data',data);process.stdin.on('end',end);process.stdin.resume();
});}
// After the final handshake/results no future input is authorized. A paused
// Windows pipe remains a referenced handle, so close this owned channel rather
// than forcing process.exit or waiting for supervisor timeout.
export function closeOwnedSupervisorInput(input){input.destroy();}
export async function main(){
  if(process.argv.length!==4||process.env.PAL_APPROVED_P6_DOCUMENT_INTAKE!=='JR_ONE_RUN')fail('APPROVAL');
  const [planPath,planHash]=process.argv.slice(2);plainFile(planPath);const bytes=fs.readFileSync(planPath);
  if(bytes.length>8388608||digest(bytes)!==planHash)fail('PLAN_HASH');const plan=requireStartupPlan(JSON.parse(bytes));
  if(normalize(process.execPath)!==plan.node||normalize(process.cwd())!==C.root||normalize(os.tmpdir())!==C.root+'/temp')fail('ENV');
  if(await deadline(supervisorLine(),10000,'GO_TIMEOUT')!==`GO ${planHash}\n`)fail('GO');
  const startedAtMs=Date.now(),nonce=randomBytes(16).toString('hex');let unsafe=false,closing=false,phaseBytes=0;
  writeNew(C.root+'/startup-phases.jsonl','');
  const reporter=createStartupReporter({startedAtMs,now:Date.now,write:row=>{
    phaseBytes+=Buffer.byteLength(row);if(phaseBytes>16384)fail('PHASE_CAP');fs.appendFileSync(C.root+'/startup-phases.jsonl',row);
  }}),report=reporter.report;
  const active=()=>{if(unsafe||Date.now()<startedAtMs||Date.now()>=startedAtMs+C.hostMs+(closing?C.closeMs:0))fail('WORK_TIMEOUT');return true;};
  const verify=()=>{active();for(const pin of plan.files){active();verifyFile(pin);}verifyStartupAliases();active();};
  let backend,bootstrap,network,journal,journalReadback,backendStarted=false,backendAdmitted=false,result;
  const children=[],nativeSpawn=child.spawn,nativeCreateServer=http.createServer,nativeConnect=net.connect;
  function launch(binary,args){active();const handle=Reflect.apply(nativeSpawn,child,[binary,args,
    {shell:false,windowsHide:true,cwd:C.root,env:process.env,stdio:['ignore','pipe','pipe']}]);children.push(handle);
    fs.appendFileSync(C.root+'/children.jsonl',JSON.stringify({label:'firestore',pid:handle.pid,spawnfile:handle.spawnfile,
      spawnargs:handle.spawnargs,startedAt:new Date().toISOString()})+'\n');handle.once('error',()=>{unsafe=true;});return handle;
  }
  function capture(stream,name){let total=0;stream.on('data',chunk=>{total+=chunk.length;if(total>C.streamBytes){unsafe=true;return;}
    try{fs.appendFileSync(C.root+'/'+name,chunk);}catch{unsafe=true;}});stream.once('error',()=>{unsafe=true;});}
  const waitPort=async port=>{const until=Math.min(startedAtMs+C.hostMs,Date.now()+30000);while(Date.now()<until){active();
    const ready=await new Promise(resolve=>{const socket=Reflect.apply(nativeConnect,net,[{host:C.host,port}]);let done=false;
      const finish=value=>{if(done)return;done=true;socket.once('close',()=>resolve(value));socket.destroy();};
      socket.setTimeout(200);socket.once('connect',()=>finish(true));socket.once('error',()=>finish(false));socket.once('timeout',()=>finish(false));});
    if(ready)return;await new Promise(resolve=>setTimeout(resolve,100));}fail('BACKEND_READINESS');};
  async function permission(marker,line,payload){active();const waiting=supervisorLine();writeNew(C.root+'/'+marker,JSON.stringify(payload)+'\n');
    if(await deadline(waiting,15000,'SUPERVISOR_TIMEOUT')!==line)fail('SUPERVISOR_REPLY');active();}
  try{
    report('GENERATE');verify();const bundle=buildDocumentInitiationSource();if(digest(JSON.stringify(bundle))!==C.version)fail('BUNDLE');
    const nativeSource=prepareDocumentServerClientNativeSource(),prepared=startupGenerated({startedAtMs,nonce,expectedParentProcessId:process.pid,planSha256:planHash});
    const pinned=new Set(plan.files.map(p=>p.path)),generatedPins=[];
    for(const helper of prepared.manifest.externalHelpers)if(!pinned.has(helper))fail('HELPER_PIN');
    for(const [name,text]of Object.entries(prepared.files)){const target=C.root+'/candidate/'+name;writeNew(target,text);
      generatedPins.push({path:target,bytes:Buffer.byteLength(text),sha256:digest(text)});}
    writeNew(C.root+'/candidate/firestore.p6.rules',plan.rules.firestore);
    writeNew(C.root+'/generated-manifest.json',JSON.stringify({startedAtMs,nonce,hostPid:process.pid,files:generatedPins,source:prepared.manifest},null,2)+'\n');
    const factories=(await import(pathToFileURL(C.root+'/candidate/'+prepared.manifest.factoryEntry).href)).createDocumentIntakeFactories();
    const networkModule=await import(pathToFileURL(C.root+'/candidate/server-network.mjs').href);
    result=await runStartupLifecycle({report,
      verify:async()=>{verify();for(const pin of generatedPins)verifyFile(pin);if(digest(fs.readFileSync(C.root+'/candidate/firestore.p6.rules'))!==C.firestoreRules)fail('RULES');},
      startBackend:async()=>{if(backendStarted)fail('BACKEND_RETRY');backendStarted=true;
        backend=launch(plan.java,['-Duser.language=en','-Djava.net.preferIPv4Stack=true','-jar',plan.firestoreJar,
          '--host','127.0.0.1','--port','8095','--webchannel_port','8096','--websocket_port','9152',
          '--project_id',C.project,'--single_project_mode','true','--rules',C.root+'/candidate/firestore.p6.rules']);
        capture(backend.stdout,'firestore.stdout');capture(backend.stderr,'firestore.stderr');return backend;},
      admitBackend:async()=>{await waitPort(C.firestore);await waitPort(C.webchannel);await waitPort(C.websocket);
        await permission('engines-ready.json',`READY ${planHash}\n`,{hostPid:process.pid,ports:[8095,8096,9152]});backendAdmitted=true;},
      startServer:async()=>{active();if(!backendAdmitted)fail('BACKEND_NOT_ADMITTED');
        network=networkModule.installDocumentIntakeServerNetworkGuard({ports:{net,tls,dns,dnsPromises,dgram,child,workers,global:globalThis,sync:syncBuiltinESMExports},createServer:nativeCreateServer});
        const {privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
        const credential=Object.freeze({client_email:'synthetic-firestore-host@example.invalid',private_key:privateKey.export({type:'pkcs8',format:'pem'})});
        journal=startupJournal(fs);bootstrap=createDocumentIntakeServerBootstrap({network,nativeSource,moduleApi:Module,
          sourceIo:intakeSourceIo,isBuiltin,
          credential,startedAtMs,env:process.env,journalIo:journal.io,factories,bundle,now:Date.now,assertScope:active,report,startupOnly:true});
        await deadline(bootstrap.start(),Math.max(1,startedAtMs+C.hostMs-Date.now()),'WORK_TIMEOUT',()=>{unsafe=true;});active();},
      admitServer:()=>permission('startup-ready.json',`PROBE ${planHash}\n`,{hostPid:process.pid,planSha256:planHash,startupReady:true}),
      closeServer:async()=>{closing=true;if(bootstrap)await deadline(bootstrap.close(),C.closeMs,'CLOSE_TIMEOUT',()=>{unsafe=true;});
        else if(network)network.close();
        if(bootstrap){const d=bootstrap.diagnostic();if(d.phase!=='CLOSED'||!d.native?.terminated||!d.network?.restored)fail('SERVER_CLOSURE');}
        if(journal)journalReadback=journal.verifyClosed();},
      closeBackend:async handle=>{if(handle.exitCode!==null||handle.signalCode!==null)return;
        await deadline(new Promise((resolve,reject)=>{handle.once('close',resolve);if(!handle.kill('SIGTERM'))reject(Error('BACKEND_STOP'));}),10000,'CLOSE_TIMEOUT');},
      proveStopped:async()=>{for(const handle of children)if(handle.exitCode===null&&handle.signalCode===null)fail('CHILD_REMAINS');}
    });
  }catch(error){result={passed:false,primary:summarizeStartupFailure(error),closure:['OUTER_JOB_REQUIRED'],fullMatrixRun:false};}
  // Both pass and failure receive bounded, secret-free results. The external
  // supervisor separately proves kernel/process/listener shutdown.
  writeNew(C.root+'/host-result.json',JSON.stringify({result,lastPhase:reporter.snapshot(),journalReadback:journalReadback??null,
    bootstrap:bootstrap?.diagnostic()??null,processShutdownProven:false},null,2)+'\n');
  closeOwnedSupervisorInput(process.stdin);
  if(!result.passed){
    // Durable result precedes the failure signal. The parent must stop its Job
    // promptly; exitCode alone cannot end a Node host with a live Java child.
    writeNew(C.root+'/host-failed',planHash+'\n');fail('QUALIFICATION_FAILED');
  }
  process.stdout.write('P6_INTAKE_STARTUP_PASS|EXPECTED_FAILURE_RECORDED|NO_MATRIX\n');
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))main().then(()=>{process.exitCode=0;},()=>{
  process.stderr.write('P6_INTAKE_STARTUP_FAILED|EVIDENCE_RETAINED\n');process.exitCode=1;
});
