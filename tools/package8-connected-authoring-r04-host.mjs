// PREPARED ONLY. Never invoke without the exact approved one-use supervisor.
// No SDK evaluation, process or network on import. All evidence is retained.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import dgram from 'node:dgram';
import cp from 'node:child_process';
import workers from 'node:worker_threads';
import Module,{createRequire,syncBuiltinESMExports,isBuiltin,registerHooks} from 'node:module';
import {fileURLToPath} from 'node:url';
import {C,digest,normalize,requireConnectedAuthoringPlan,firestoreArguments,loopbackOptions} from './package8-connected-authoring-r04-scope.mjs';
import {loadConnectedAuthoringSource} from '../tests/security-emulator/connected-authoring-r04-source-loader.mjs';
import {connectedAuthoringFixture} from '../tests/security-emulator/connected-authoring-r04-matrix.mjs';
import {runConnectedAuthoringMatrix} from '../tests/security-emulator/connected-authoring-r04-matrix.mjs';
import {buildRetainedProviderSourceManifest} from './package6-retained-provider-source.mjs';
import {verifyRetainedSourceIdentity} from './package6-retained-source-identity.mjs';
import {installCurrentRecoveryDnsGuard} from './package8-current-recovery-r02-dns.mjs';
import {flushSuccessfulCompletion} from './package8-current-exit-r01-helper.mjs';
const fail=s=>{throw Error('P8_CURRENT_RECOVERY_'+s);};
export function createConnectedOperationLease(elapsed,primaryMs){
  if(typeof elapsed!=='function'||!Number.isSafeInteger(primaryMs)||primaryMs<1)fail('LEASE_ARGUMENTS');
  let reason=null;
  const revoke=value=>{if(reason===null)reason=value;};
  const assertActive=()=>{
    if(reason!==null)fail('LEASE_REVOKED');
    let time;try{time=elapsed();}catch{revoke('CLOCK_FAILURE');fail('LEASE_REVOKED');}
    if(!Number.isFinite(time)||time<0||time>=primaryMs){revoke('DEADLINE_OR_CLOCK');fail('LEASE_REVOKED');}
  };
  return Object.freeze({assertActive,revoke,reason:()=>reason});
}
export function connectedHostBudget(go,planHash,now=Date.now){
  const match=/^GO ([a-f0-9]{64}) ([1-9][0-9]{0,5})\n$/.exec(go);
  if(!match||match[1]!==planHash||Number(match[2])>C.hostMs||Number(match[2])<=C.closureMs)fail('GO');
  const started=now(),budget=Number(match[2]),primaryMs=budget-C.closureMs;
  const elapsed=()=>{const n=now()-started;if(!Number.isFinite(n)||n<0)fail('CLOCK');return n;};
  return Object.freeze({started,budget,primaryMs,elapsed});
}
function plain(name){const s=fs.lstatSync(name);if(!s.isFile()||s.isSymbolicLink()||normalize(fs.realpathSync(name))!==normalize(path.resolve(name)))fail('FILE');return s;}
export function createEvidenceWriter(io,root){
  let metadata=0;return (name,data,append=false)=>{
    const bytes=Buffer.byteLength(data),snapshot=name==='final-owned-records.json';
    if(!/^(?:[a-zA-Z0-9_.-]+|candidate\/firestore\.p8\.rules)$/.test(name))fail('EVIDENCE_PATH');
    if(snapshot){if(append||bytes>C.snapshotBytes)fail('SNAPSHOT_BOUND');}
    else {const limit=name==='host-result.json'?C.metadataBytes:C.metadataBytes-4096;
      if(metadata+bytes>limit||name==='host-result.json'&&bytes>4096)fail('METADATA_CAP');metadata+=bytes;}
    if(append)io.appendFileSync(root+'/'+name,data);else io.writeFileSync(root+'/'+name,data,{flag:'wx',mode:0o600});
  };
}
export async function closeConnectedResources(resources,remaining,within){
  const result={sdk:'not-created',app:'not-created',backend:'not-created'};
  for(const name of ['sdk','app','backend'])if(typeof resources[name]==='function'){
    try{const ms=Math.min(10000,remaining());if(ms<=0)throw Error('closure budget');await within(resources[name](),ms,'CLOSURE_'+name);result[name]='closed';}
    catch{result[name]='failed';}
  }
  return Object.freeze({...result,ok:!Object.values(result).includes('failed')});
}
function supervisorLine(){return new Promise((resolve,reject)=>{
  let text='';const clean=()=>{process.stdin.off('data',data);process.stdin.off('end',end);process.stdin.pause();};
  const end=()=>{clean();reject(Error('P8_CURRENT_RECOVERY_SUPERVISOR_EOF'));};
  const data=b=>{text+=b;if(Buffer.byteLength(text)>100){clean();reject(Error('P8_CURRENT_RECOVERY_HANDSHAKE_CAP'));}
    else if(text.includes('\n')){clean();resolve(text);}};
  process.stdin.setEncoding('utf8');process.stdin.on('data',data);process.stdin.on('end',end);process.stdin.resume();
});}
async function deadline(p,ms,label){let timer;try{return await Promise.race([p,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('P8_CURRENT_RECOVERY_'+label)),ms);})]);}finally{clearTimeout(timer);}}
export async function main(){
  if(process.argv.length!==4||process.env.PAL_APPROVED_P8_CONNECTED_AUTHORING_R04!=='DUKE_ONE_RUN')fail('APPROVAL');
  const [planPath,planHash]=process.argv.slice(2);plain(planPath);const raw=fs.readFileSync(planPath);
  if(raw.length>C.planBytes||digest(raw)!==planHash)fail('PLAN_HASH');const plan=requireConnectedAuthoringPlan(JSON.parse(raw));
  if(normalize(process.execPath)!==plan.node||normalize(process.cwd())!==C.root||normalize(os.tmpdir())!==C.root+'/temp')fail('ENV');
  const go=await deadline(supervisorLine(),10000,'GO_TIMEOUT');
  const {started,budget,primaryMs,elapsed}=connectedHostBudget(go,planHash);
  const lease=createConnectedOperationLease(elapsed,primaryMs);
  let unsafe=false,closing=false,poisoned=false,backend,app,db,deleteApp,primary='failed',rejectFatal;
  const fatal=new Promise((_,reject)=>{rejectFatal=reject;});fatal.catch(()=>{});
  const poison=s=>{lease.revoke('FATAL_'+s);unsafe=true;poisoned=true;rejectFatal(Error('P8_CONNECTED_AUTHORING_'+s));};
  const active=()=>{lease.assertActive();if(unsafe){lease.revoke('UNSAFE');fail('EXPIRED');}};
  const write=createEvidenceWriter(fs,C.root),nativeSpawn=cp.spawn,nativeConnect=net.connect;
  const phase=s=>{active();write('phases.jsonl',JSON.stringify({phase:s,elapsedMs:elapsed()})+'\n',true);};
  const run=async()=>{
  const pinMap=new Map(plan.files.map(p=>[p.path.toLowerCase(),p]));
  const pinBudget=()=>{if(closing){if(elapsed()>=budget)fail('CLOSURE_EXPIRED');}else active();};
  const verifyPin=p=>{pinBudget();const s=plain(p.path);if(s.size!==p.bytes||digest(fs.readFileSync(p.path))!==p.sha256)fail('PIN');pinBudget();};
  for(const pin of plan.files)verifyPin(pin);
  const retained=buildRetainedProviderSourceManifest(fs,active);active();
  const identity=verifyRetainedSourceIdentity(retained);
  if(identity.identitySha256!==plan.sdkSourceIdentity||digest(JSON.stringify(retained.files))!==plan.sdkFilesSha256)fail('SDK_IDENTITY');
  const source=loadConnectedAuthoringSource(fs.readFileSync(C.repo+'/PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R07.json'));
  const ownership=connectedAuthoringFixture(plan.owner,source);
  if(JSON.stringify(ownership.manifest)!==JSON.stringify(plan.ownedPaths))fail('OWNERSHIP');
  write('OWNED_PATHS.json',JSON.stringify({owner:plan.owner,paths:plan.ownedPaths,cleanup:'NONE_RETAIN_ALL_EVIDENCE'})+'\n');
  write('candidate/firestore.p8.rules',plan.rules.firestore);
  const permission=async(marker,line)=>{const waiting=supervisorLine();write(marker,JSON.stringify({hostPid:process.pid})+'\n');
    if(await deadline(waiting,15000,'ADMISSION_TIMEOUT')!==line)fail('ADMISSION');};
  const waitPort=async port=>{const until=Date.now()+30000;while(Date.now()<until){active();const ok=await new Promise(resolve=>{
    const s=nativeConnect({host:'127.0.0.1',port});let done=false;const end=v=>{if(done)return;done=true;s.once('close',()=>resolve(v));s.destroy();};
    s.setTimeout(200);s.once('connect',()=>end(true));s.once('timeout',()=>end(false));s.once('error',()=>end(false));});if(ok)return;
    await new Promise(resolve=>setTimeout(resolve,100));}fail('BACKEND_TIMEOUT');};
  const capture=(stream,name)=>{let n=0;stream.on('data',b=>{n+=b.length;if(n>C.outputBytes){poison('OUTPUT_CAP');return;}
    try{fs.appendFileSync(C.root+'/'+name,b);}catch{poison('OUTPUT_WRITE');}});stream.once('error',()=>poison('PIPE_ERROR'));};
    phase('START_BACKEND');backend=nativeSpawn(plan.java,firestoreArguments(plan),{shell:false,windowsHide:true,cwd:C.root,env:process.env,stdio:['ignore','pipe','pipe']});
    write('children.jsonl',JSON.stringify({label:'firestore',pid:backend.pid,spawnfile:backend.spawnfile,spawnargs:backend.spawnargs})+'\n',true);
    backend.once('error',()=>poison('BACKEND_ERROR'));capture(backend.stdout,'firestore.stdout');capture(backend.stderr,'firestore.stderr');
    for(const port of [8095,8096,9152])await waitPort(port);
    await permission('engines-ready.json',`READY ${planHash}\n`);phase('BACKEND_ADMITTED');
    // Install before any SDK load. Source-pinned CJS and ESM loads only; no
    // addon, arbitrary resolution, subprocess, UDP, TLS or external TCP.
    const originalResolve=Module._resolveFilename,originalLoad=Module._load;
    const nativeRead=fs.readFileSync,nativeReadAsync=fs.readFile;
    const filePin=name=>{
      if(typeof name!=='string'&&!(name instanceof URL))fail('RESOURCE_PATH');
      const resolved=normalize(fs.realpathSync(name instanceof URL?fileURLToPath(name):name)),pin=pinMap.get(resolved.toLowerCase());
      if(!pin)fail('UNPINNED_RESOURCE');return pin;
    };
    fs.readFileSync=function(name,options){
      const pin=filePin(name),b=Reflect.apply(nativeRead,fs,[pin.path]);
      if(b.length!==pin.bytes||digest(b)!==pin.sha256)fail('RESOURCE_PIN');
      const encoding=typeof options==='string'?options:options?.encoding;return encoding?b.toString(encoding):b;
    };
    fs.readFile=function(name,options,callback){
      const cb=typeof options==='function'?options:callback;
      if(typeof cb!=='function')fail('RESOURCE_CALLBACK');const pin=filePin(name);
      return Reflect.apply(nativeReadAsync,fs,[pin.path,(error,b)=>{
        if(error){cb(Error('P8_CURRENT_RECOVERY_RESOURCE_READ'));return;}
        if(b.length!==pin.bytes||digest(b)!==pin.sha256){cb(Error('P8_CURRENT_RECOVERY_RESOURCE_PIN'));return;}
        const encoding=typeof options==='string'?options:typeof options==='object'?options?.encoding:null;cb(null,encoding?b.toString(encoding):b);
      }]);
    };
    fs.promises.readFile=async(name,options)=>fs.readFileSync(name,options);
    // SDK resource streams are not part of this closed reader.
    fs.createReadStream=()=>fail('RESOURCE_STREAM_DENIED');
    Module._load=function(spec,parent,isMain){if(isBuiltin(spec))return originalLoad.apply(this,arguments);
      const resolved=normalize(fs.realpathSync(originalResolve.call(Module,spec,parent,isMain)));
      if(resolved.endsWith('.node'))fail('NATIVE_ADDON');const pin=pinMap.get(resolved.toLowerCase());if(!pin)fail('UNPINNED_IMPORT');verifyPin(pin);
      return originalLoad.apply(this,arguments);};
    registerHooks({load(url,context,next){if(url.startsWith('node:'))return next(url,context);
      if(!url.startsWith('file:'))fail('ESM_SCHEME');const resolved=normalize(fs.realpathSync(fileURLToPath(url))),pin=pinMap.get(resolved.toLowerCase());
      if(!pin||resolved.endsWith('.node'))fail('ESM_PIN');verifyPin(pin);return next(url,context);}});
    const originalConnect=net.Socket.prototype.connect;
    net.Socket.prototype.connect=function(...args){return Reflect.apply(originalConnect,this,loopbackOptions(args));};
    net.Server.prototype.listen=()=>fail('LISTENER_DENIED');tls.connect=()=>fail('TLS_DENIED');tls.createServer=()=>fail('TLS_DENIED');
    dgram.createSocket=()=>fail('UDP_DENIED');
    installCurrentRecoveryDnsGuard(dns);
    for(const k of ['spawn','exec','execFile','spawnSync','execSync','execFileSync','fork'])cp[k]=()=>fail('PROCESS_DENIED');
    workers.Worker=class{constructor(){fail('WORKER_DENIED');}};globalThis.fetch=()=>fail('FETCH_DENIED');syncBuiltinESMExports();
    phase('LOAD_SDK');const sdk=createRequire(C.sdk+'/package.json');
    const appSdk=sdk('firebase-admin/app'),{getFirestore,Timestamp,FieldValue}=sdk('firebase-admin/firestore');deleteApp=appSdk.deleteApp;
    app=appSdk.initializeApp({projectId:C.project},'pal-p8-connected-authoring-r04');db=getFirestore(app);
    phase('RUN_MATRIX');const result=await deadline(runConnectedAuthoringMatrix({source,db,Timestamp,FieldValue,owner:plan.owner,assertActive:active}),Math.min(C.matrixMs,primaryMs-elapsed()),'MATRIX_TIMEOUT');
    phase('MATRIX_RETURNED');
    const {evidenceSnapshot,...summary}=result;
    const snapshotText=JSON.stringify({format:'pal-p8-connected-authoring-final-owned-rows-v1',sourceVersion:C.version,owner:plan.owner,records:evidenceSnapshot})+'\n';
    if(Buffer.byteLength(snapshotText)>C.snapshotBytes||evidenceSnapshot.length!==14)fail('SNAPSHOT_BOUND');
    write('final-owned-records.json',snapshotText);
    write('matrix-result.json',JSON.stringify({...summary,finalSnapshot:{file:'final-owned-records.json',bytes:Buffer.byteLength(snapshotText),sha256:digest(snapshotText),records:14},qualification:'CONNECTED_AUTHORING_LOCAL_FIRESTORE_SYNTHETIC_AUTH_NOT_BROWSER_HTTP_RULES'},null,2)+'\n');
    await permission('matrix-complete.json',`RECHECK ${planHash}\n`);phase('LISTENERS_RECHECKED');
  };
  try{await deadline(Promise.race([run(),fatal]),primaryMs,'HOST_WORK_TIMEOUT');active();primary='passed';}catch{lease.revoke('PRIMARY_FAILURE');primary='failed';}
  lease.revoke('RESOURCE_CLOSURE');unsafe=true;closing=true;
  const closure=await closeConnectedResources({sdk:db?()=>db.terminate():null,app:app?()=>deleteApp(app):null,
    backend:backend?()=>new Promise((resolve,reject)=>{if(backend.exitCode!==null||backend.signalCode!==null){resolve();return;}
      backend.once('close',resolve);if(!backend.kill('SIGTERM'))reject(Error('BACKEND_STOP'));}):null},()=>budget-elapsed(),deadline);
  const accepted=primary==='passed'&&closure.ok&&['sdk','app','backend'].every(k=>closure[k]==='closed')&&!poisoned&&elapsed()<budget;
  write('host-result.json',JSON.stringify({kind:'CONNECTED_AUTHORING_R04',sourceVersion:C.version,primary,closure,accepted,
    finalSnapshotRecords:primary==='passed'?14:0,databasePersistence:false,ephemeralDatabaseEndsOnShutdown:true,deleteCalls:0,processShutdownProven:false,elapsedMs:elapsed()})+'\n');
  if(!accepted)fail('PRIMARY_OR_CLOSURE_FAILED');
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  main().then(()=>flushSuccessfulCompletion({write:process.stdout.write.bind(process.stdout),exit:process.exit.bind(process),schedule:setTimeout,cancel:clearTimeout}),
    ()=>{process.stderr.write('P8_CURRENT_RECOVERY_HOST_FAILED|EVIDENCE_RETAINED\n');process.exit(1);});
}
