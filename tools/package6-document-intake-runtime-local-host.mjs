// PREPARED ONLY. One future exact approved supervisor invocation; never a probe.
// Importing this module creates no SDK, credential, listener, backend or process.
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
import {INTAKE_LOCAL as C,normalize,digest,requireIntakeLocalPlan,intakeFirestoreArguments,
  prepareIntakeLocalGenerated,runIntakeLocalLifecycle,createIntakeJournalIo} from './package6-document-intake-runtime-local-scope.mjs';
import {prepareDocumentServerClientNativeSource} from './package6-document-server-client-native-source.mjs';
import {buildDocumentInitiationSource} from './package6-document-initiation-source.mjs';
import {createDocumentIntakeServerBootstrap} from './package6-document-intake-runtime-server-bootstrap.mjs';
import {createDocumentIntakeClientSession} from './package6-document-intake-runtime-client-session.mjs';
const fail=reason=>{throw Error('P6_INTAKE_HOST_'+reason);};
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
  timer=setTimeout(()=>reject(Error('P6_INTAKE_HOST_'+label)),ms);})]);}finally{clearTimeout(timer);}}
function supervisorLine(){return new Promise((resolve,reject)=>{
  let text='';const clean=()=>{process.stdin.off('data',data);process.stdin.off('end',end);process.stdin.pause();};
  const end=()=>{clean();reject(Error('P6_INTAKE_HOST_SUPERVISOR_EOF'));};
  const data=chunk=>{text+=chunk;if(Buffer.byteLength(text)>120){clean();reject(Error('P6_INTAKE_HOST_HANDSHAKE_CAP'));}
    else if(text.includes('\n')){clean();resolve(text);}};
  process.stdin.setEncoding('utf8');process.stdin.on('data',data);process.stdin.on('end',end);process.stdin.resume();
});}
export async function main(){
  if(process.argv.length!==4||process.env.PAL_APPROVED_P6_DOCUMENT_INTAKE!=='CONTROL_ROOM_ONE_RUN')fail('APPROVAL');
  const [planPath,planHash]=process.argv.slice(2);plainFile(planPath);
  const bytes=fs.readFileSync(planPath);if(bytes.length>8388608||digest(bytes)!==planHash)fail('PLAN_HASH');
  const plan=requireIntakeLocalPlan(JSON.parse(bytes));
  if(normalize(process.execPath)!==plan.node||normalize(process.cwd())!==C.root||normalize(os.tmpdir())!==C.root+'/temp')fail('ENV');
  if(await deadline(supervisorLine(),10000,'GO_TIMEOUT')!==`GO ${planHash}\n`)fail('GO');
  const startedAtMs=Date.now(),nonce=randomBytes(16).toString('hex');
  const verify=()=>{for(const pin of plan.files)verifyFile(pin);};
  verify();
  const bundle=buildDocumentInitiationSource();if(digest(JSON.stringify(bundle))!==C.version)fail('BUNDLE');
  const nativeSource=prepareDocumentServerClientNativeSource();
  const prepared=prepareIntakeLocalGenerated({startedAtMs,nonce,expectedParentProcessId:process.pid,planSha256:planHash});
  const pinned=new Set(plan.files.map(p=>p.path));
  for(const helper of prepared.manifest.externalHelpers)if(!pinned.has(helper))fail('GENERATED_HELPER_PIN');
  const generatedPins=[];
  for(const [name,text]of Object.entries(prepared.files)){
    const target=C.root+'/candidate/'+name;writeNew(target,text);
    generatedPins.push({path:target,bytes:Buffer.byteLength(text),sha256:digest(text)});
  }
  writeNew(C.root+'/candidate/firestore.p6.rules',plan.rules.firestore);
  writeNew(C.root+'/generated-manifest.json',JSON.stringify({startedAtMs,nonce,hostPid:process.pid,files:generatedPins,
    source:prepared.manifest},null,2)+'\n');
  const verifyGenerated=()=>{for(const pin of generatedPins)verifyFile(pin);
    if(digest(fs.readFileSync(C.root+'/candidate/firestore.p6.rules'))!==C.firestoreRules)fail('RULES');};
  const factories=(await import(pathToFileURL(C.root+'/candidate/'+prepared.manifest.factoryEntry).href)).createDocumentIntakeFactories();
  const networkModule=await import(pathToFileURL(C.root+'/candidate/server-network.mjs').href);
  // Capture one launch seam before SDK containment. Only the exact two owner
  // operations below can call it; SDKs receive no launcher or authority token.
  const nativeSpawn=child.spawn,nativeCreateServer=http.createServer,nativeConnect=net.connect;
  const children=[];let backend,client,bootstrap,session,network,clientClosed=false,clientCode=null,clientEof=false,clientStdoutBytes=0;
  let backendAdmitted=false,clientAdmitted=false,releaseUsed=false,clientStarted=false,backendStarted=false,unsafe=false,clientFailure=null;
  let rejectFatal;const fatal=new Promise((_,reject)=>{rejectFatal=reject;});fatal.catch(()=>{});
  const poison=reason=>{unsafe=true;clientFailure??=reason;rejectFatal(Error('P6_INTAKE_HOST_'+reason));};
  const active=()=>{if(unsafe||Date.now()<startedAtMs||Date.now()>=startedAtMs+C.hostMs)fail('SCOPE');return true;};
  function launch(binary,args,options,label){
    active();const handle=Reflect.apply(nativeSpawn,child,[binary,args,{...options,shell:false,windowsHide:true,cwd:C.root,env:process.env}]);
    children.push(handle);
    fs.appendFileSync(C.root+'/children.jsonl',JSON.stringify({label,pid:handle.pid,spawnfile:handle.spawnfile,
      spawnargs:handle.spawnargs,startedAt:new Date().toISOString()})+'\n');
    handle.once('error',()=>poison('CHILD_ERROR'));return handle;
  }
  function capture(stream,name,cap){
    let total=0;stream.on('data',chunk=>{total+=chunk.length;if(total>cap){poison('CHILD_OUTPUT_CAP');return;}
      try{fs.appendFileSync(C.root+'/'+name,chunk);}catch{poison('CHILD_OUTPUT_WRITE');}});
    stream.once('error',()=>poison('CHILD_PIPE_ERROR'));
  }
  const waitPort=async port=>{
    const until=Math.min(startedAtMs+C.hostMs,Date.now()+30000);
    while(Date.now()<until){active();
      const ready=await new Promise(resolve=>{
        const socket=Reflect.apply(nativeConnect,net,[{host:C.host,port}]);let complete=false;
        const finish=value=>{if(complete)return;complete=true;socket.once('close',()=>resolve(value));socket.destroy();};
        socket.setTimeout(200);socket.once('connect',()=>finish(true));socket.once('error',()=>finish(false));socket.once('timeout',()=>finish(false));
      });
      if(ready)return;await new Promise(resolve=>setTimeout(resolve,100));
    }fail('BACKEND_READINESS');
  };
  async function permission(marker,line,payload){
    active();const waiting=supervisorLine();writeNew(C.root+'/'+marker,JSON.stringify(payload)+'\n');
    if(await deadline(waiting,15000,'SUPERVISOR_TIMEOUT')!==line)fail('SUPERVISOR_REPLY');active();
  }
  const serverFacade=Object.freeze({
    takeServerReceipt:id=>bootstrap.session().takeServerReceipt(id),
    validate:()=>bootstrap.session().validate(),close:()=>bootstrap.close()
  });
  let clientExit,journal,journalReadback;
  const result=await deadline(Promise.race([fatal,runIntakeLocalLifecycle({
    verify:async()=>{active();verify();verifyGenerated();},
    startBackend:async()=>{
      if(backendStarted)fail('BACKEND_RETRY');backendStarted=true;
      backend=launch(plan.java,intakeFirestoreArguments(plan),{stdio:['ignore','pipe','pipe']},'firestore');
      capture(backend.stdout,'firestore.stdout',C.streamBytes);capture(backend.stderr,'firestore.stderr',C.streamBytes);
      return backend;
    },
    admitBackend:async()=>{
      await waitPort(C.firestore);await waitPort(C.webchannel);await waitPort(C.websocket);
      await permission('engines-ready.json',`READY ${planHash}\n`,{hostPid:process.pid,ports:[8095,8096,9152]});backendAdmitted=true;
    },
    startServer:async()=>{
      active();if(!backendAdmitted)fail('BACKEND_NOT_ADMITTED');
      network=networkModule.installDocumentIntakeServerNetworkGuard({
        ports:{net,tls,dns,dnsPromises,dgram,child,workers,global:globalThis,sync:syncBuiltinESMExports},createServer:nativeCreateServer});
      const {privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
      const credential=Object.freeze({client_email:'synthetic-firestore-host@example.invalid',
        private_key:privateKey.export({type:'pkcs8',format:'pem'})});
      journal=createIntakeJournalIo(fs);
      bootstrap=createDocumentIntakeServerBootstrap({network,nativeSource,moduleApi:Module,
        sourceIo:Object.freeze({readFileSync:fs.readFileSync,lstatSync:fs.lstatSync,realpathSync:fs.realpathSync}),isBuiltin,
        credential,startedAtMs,env:process.env,journalIo:journal.io,
        factories,bundle,now:Date.now,assertScope:active});
      await bootstrap.start();return bootstrap;
    },
    startClient:async()=>{
      active();if(clientStarted)fail('CLIENT_RETRY');clientStarted=true;
      // Separate process + private inherited pipe. It cannot import the native
      // wrapper or issue a request until the exact supervisor release below.
      client=launch(plan.node,[C.root+'/candidate/client-main.mjs'],{stdio:['pipe','pipe','pipe','ipc'],serialization:'json'},'client');
      clientExit=new Promise(resolve=>client.once('close',(code,signal)=>{clientClosed=true;clientCode=code;resolve({code,signal});}));
      client.stdout.on('data',chunk=>{clientStdoutBytes+=chunk.length;if(clientStdoutBytes>C.clientBytes){poison('CLIENT_OUTPUT_CAP');return;}
        try{if(!session||!releaseUsed)fail('EARLY_CLIENT_OUTPUT');session.pushOutput(chunk);fs.appendFileSync(C.root+'/client.stdout',chunk);}catch{poison('CLIENT_OUTPUT');}});
      client.stdout.once('end',()=>{clientEof=true;});client.stdout.once('error',()=>poison('CLIENT_PIPE'));
      capture(client.stderr,'client.stderr',C.streamBytes);
      return client;
    },
    admitClient:async()=>{
      await permission('client-waiting.json',`CLIENT ${planHash} ${client.pid}\n`,{hostPid:process.pid,clientPid:client.pid,planSha256:planHash});
      clientAdmitted=true;
      const pid=client.pid;
      session=createDocumentIntakeClientSession({channel:client,server:serverFacade,nonce,processId:pid,startedAtMs,
        assertOwnedProcess:a=>active()&&clientAdmitted&&a.nonce===nonce&&a.processId===pid&&a.startedAtMs===startedAtMs&&client.pid===pid,
        now:Date.now,setTimer:setTimeout,clearTimer:clearTimeout});
    },
    releaseClient:async()=>{
      active();if(!clientAdmitted||releaseUsed)fail('CLIENT_RELEASE');releaseUsed=true;
      await deadline(new Promise((resolve,reject)=>{client.stdin.end(`GO ${planHash} ${client.pid}\n`,'utf8',error=>error?reject(Error('P6_INTAKE_CLIENT_RELEASE_WRITE')):resolve());}),15000,'CLIENT_RELEASE_TIMEOUT');
    },
    collectClient:async()=>{
      const exit=await deadline(clientExit,120000,'CLIENT_TIMEOUT');
      if(exit.code!==0||exit.signal!==null||!clientEof||clientStdoutBytes<1||clientFailure)fail('CLIENT_EXIT');
      await session.settle();return session.finishOutput();
    },
    recheck:()=>permission('intake-complete.json',`RECHECK ${planHash}\n`,{hostPid:process.pid,intakeComplete:true}),
    validate:()=>session.validate(),
    quiesceClient:async()=>{if(client&&!clientClosed)fail('CLIENT_NOT_QUIESCENT');},
    closeServer:async()=>{
      if(session)await session.close();else if(bootstrap)await bootstrap.close();
      else if(network)network.close();
      if(bootstrap){const d=bootstrap.diagnostic();if(d.phase!=='CLOSED'||!d.native?.terminated||!d.network?.restored)fail('SERVER_CLOSURE');}
      if(journal)journalReadback=journal.verifyClosed();
    },
    closeBackend:async handle=>{
      if(handle.exitCode!==null||handle.signalCode!==null)return;
      await deadline(new Promise((resolve,reject)=>{handle.once('close',resolve);if(!handle.kill('SIGTERM'))reject(Error('P6_INTAKE_BACKEND_STOP'));}),10000,'BACKEND_STOP_TIMEOUT');
    },
    proveStopped:async()=>{for(const handle of children)if(handle.exitCode===null&&handle.signalCode===null)fail('CHILD_REMAINS');}
  })]),C.hostMs,'HOST_TIMEOUT');
  writeNew(C.root+'/host-result.json',JSON.stringify({result,clientCode,clientStdoutBytes,clientEof,journalReadback,
    bootstrap:bootstrap.diagnostic(),processShutdownProven:false},null,2)+'\n');
  process.stdout.write('P6_INTAKE_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP\n');
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  main().then(()=>{process.exitCode=0;},()=>{process.stderr.write('P6_INTAKE_HOST_FAILED|EVIDENCE_RETAINED\n');process.exitCode=1;});
}

