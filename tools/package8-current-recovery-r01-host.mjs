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
import {C,digest,normalize,requireCurrentRecoveryPlan,firestoreArguments,loopbackOptions} from './package8-current-recovery-r01-scope.mjs';
import {loadCurrentRecoverySource} from '../tests/security-emulator/current-recovery-r01-source-loader.mjs';
import {currentRecoveryFixture} from '../tests/security-emulator/current-recovery-r01-fixture.mjs';
import {runCurrentRecoveryMatrix} from '../tests/security-emulator/current-recovery-r01-matrix.mjs';
import {buildRetainedProviderSourceManifest} from './package6-retained-provider-source.mjs';
import {verifyRetainedSourceIdentity} from './package6-retained-source-identity.mjs';
const fail=s=>{throw Error('P8_CURRENT_RECOVERY_'+s);};
function plain(name){const s=fs.lstatSync(name);if(!s.isFile()||s.isSymbolicLink()||normalize(fs.realpathSync(name))!==normalize(path.resolve(name)))fail('FILE');return s;}
function write(name,data){fs.writeFileSync(C.root+'/'+name,data,{flag:'wx',mode:0o600});}
function supervisorLine(){return new Promise((resolve,reject)=>{
  let text='';const clean=()=>{process.stdin.off('data',data);process.stdin.off('end',end);process.stdin.pause();};
  const end=()=>{clean();reject(Error('P8_CURRENT_RECOVERY_SUPERVISOR_EOF'));};
  const data=b=>{text+=b;if(Buffer.byteLength(text)>100){clean();reject(Error('P8_CURRENT_RECOVERY_HANDSHAKE_CAP'));}
    else if(text.includes('\n')){clean();resolve(text);}};
  process.stdin.setEncoding('utf8');process.stdin.on('data',data);process.stdin.on('end',end);process.stdin.resume();
});}
async function deadline(p,ms,label){let timer;try{return await Promise.race([p,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('P8_CURRENT_RECOVERY_'+label)),ms);})]);}finally{clearTimeout(timer);}}
export async function main(){
  if(process.argv.length!==4||process.env.PAL_APPROVED_P8_CURRENT_RECOVERY!=='JR_ONE_RUN')fail('APPROVAL');
  const [planPath,planHash]=process.argv.slice(2);plain(planPath);const raw=fs.readFileSync(planPath);
  if(raw.length>8388608||digest(raw)!==planHash)fail('PLAN_HASH');const plan=requireCurrentRecoveryPlan(JSON.parse(raw));
  if(normalize(process.execPath)!==plan.node||normalize(process.cwd())!==C.root||normalize(os.tmpdir())!==C.root+'/temp')fail('ENV');
  if(await deadline(supervisorLine(),10000,'GO_TIMEOUT')!==`GO ${planHash}\n`)fail('GO');
  const pinMap=new Map(plan.files.map(p=>[p.path.toLowerCase(),p]));
  const verifyPin=p=>{const s=plain(p.path);if(s.size!==p.bytes||digest(fs.readFileSync(p.path))!==p.sha256)fail('PIN');};
  for(const pin of plan.files)verifyPin(pin);
  const retained=buildRetainedProviderSourceManifest();
  const identity=verifyRetainedSourceIdentity(retained);
  if(identity.identitySha256!==plan.sdkSourceIdentity||digest(JSON.stringify(retained.files))!==plan.sdkFilesSha256)fail('SDK_IDENTITY');
  const source=loadCurrentRecoverySource(fs.readFileSync(C.repo+'/PAL_CONTROL/PACKAGE_8_CURRENT_SOURCE_R01.json'));
  const ownership=currentRecoveryFixture(plan.owner,source);
  if(JSON.stringify(ownership.manifest)!==JSON.stringify(plan.ownedPaths))fail('OWNERSHIP');
  write('OWNED_PATHS.json',JSON.stringify({owner:plan.owner,paths:plan.ownedPaths,cleanup:'NONE_RETAIN_ALL_EVIDENCE'})+'\n');
  write('candidate/firestore.p8.rules',plan.rules.firestore);
  const nativeSpawn=cp.spawn,nativeConnect=net.connect;let backend;
  let unsafe=false,rejectFatal;const fatal=new Promise((_,reject)=>{rejectFatal=reject;});fatal.catch(()=>{});
  const poison=s=>{unsafe=true;rejectFatal(Error('P8_CURRENT_RECOVERY_'+s));};
  const started=Date.now(),active=()=>{if(unsafe||Date.now()<started||Date.now()-started>=C.hostMs)fail('EXPIRED');};
  const phase=s=>{active();fs.appendFileSync(C.root+'/phases.jsonl',JSON.stringify({phase:s,elapsedMs:Date.now()-started})+'\n');};
  const permission=async(marker,line)=>{const waiting=supervisorLine();write(marker,JSON.stringify({hostPid:process.pid})+'\n');
    if(await deadline(waiting,15000,'ADMISSION_TIMEOUT')!==line)fail('ADMISSION');};
  const waitPort=async port=>{const until=Date.now()+30000;while(Date.now()<until){active();const ok=await new Promise(resolve=>{
    const s=nativeConnect({host:'127.0.0.1',port});let done=false;const end=v=>{if(done)return;done=true;s.once('close',()=>resolve(v));s.destroy();};
    s.setTimeout(200);s.once('connect',()=>end(true));s.once('timeout',()=>end(false));s.once('error',()=>end(false));});if(ok)return;
    await new Promise(resolve=>setTimeout(resolve,100));}fail('BACKEND_TIMEOUT');};
  const capture=(stream,name)=>{let n=0;stream.on('data',b=>{n+=b.length;if(n>C.outputBytes){poison('OUTPUT_CAP');return;}
    try{fs.appendFileSync(C.root+'/'+name,b);}catch{poison('OUTPUT_WRITE');}});stream.once('error',()=>poison('PIPE_ERROR'));};
  const run=async()=>{
    phase('START_BACKEND');backend=nativeSpawn(plan.java,firestoreArguments(plan),{shell:false,windowsHide:true,cwd:C.root,env:process.env,stdio:['ignore','pipe','pipe']});
    fs.appendFileSync(C.root+'/children.jsonl',JSON.stringify({label:'firestore',pid:backend.pid,spawnfile:backend.spawnfile,spawnargs:backend.spawnargs})+'\n');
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
    const lookup=(host,options,callback)=>{const cb=typeof options==='function'?options:callback;
      if(!['localhost','127.0.0.1'].includes(host)||typeof cb!=='function')fail('DNS_DENIED');
      if(options?.all)cb(null,[{address:'127.0.0.1',family:4}]);else cb(null,'127.0.0.1',4);};
    for(const k of Object.keys(dns))if(/^resolve|^reverse/.test(k)&&typeof dns[k]==='function')dns[k]=()=>fail('DNS_DENIED');dns.lookup=lookup;
    for(const k of Object.keys(dns.promises))if(typeof dns.promises[k]==='function')dns.promises[k]=async()=>fail('DNS_DENIED');
    dns.promises.lookup=async(host,options)=>{if(!['localhost','127.0.0.1'].includes(host))fail('DNS_DENIED');return options?.all?[{address:'127.0.0.1',family:4}]:{address:'127.0.0.1',family:4};};
    for(const k of ['spawn','exec','execFile','spawnSync','execSync','execFileSync','fork'])cp[k]=()=>fail('PROCESS_DENIED');
    workers.Worker=class{constructor(){fail('WORKER_DENIED');}};globalThis.fetch=()=>fail('FETCH_DENIED');syncBuiltinESMExports();
    phase('LOAD_SDK');const sdk=createRequire(C.sdk+'/package.json');
    const {initializeApp,deleteApp}=sdk('firebase-admin/app'),{getFirestore,Timestamp,FieldValue}=sdk('firebase-admin/firestore');
    const app=initializeApp({projectId:C.project},'pal-p8-current-recovery-r01'),db=getFirestore(app);
    phase('RUN_MATRIX');const result=await deadline(runCurrentRecoveryMatrix({source,db,Timestamp,FieldValue,owner:plan.owner}),C.matrixMs,'MATRIX_TIMEOUT');
    phase('MATRIX_RETURNED');
    const {evidenceSnapshot,...summary}=result;
    const snapshotText=JSON.stringify({format:'pal-p8-current-recovery-final-owned-rows-v1',sourceVersion:C.version,owner:plan.owner,records:evidenceSnapshot})+'\n';
    if(Buffer.byteLength(snapshotText)>263168||evidenceSnapshot.length!==28)fail('SNAPSHOT_BOUND');
    write('final-owned-records.json',snapshotText);
    write('matrix-result.json',JSON.stringify({...summary,finalSnapshot:{file:'final-owned-records.json',bytes:Buffer.byteLength(snapshotText),sha256:digest(snapshotText),records:28},qualification:'LOCAL_NATIVE_FIRESTORE_WITH_SYNTHETIC_AUTH_NO_BROWSER_HTTP_CLIENT_RULES'},null,2)+'\n');
    await permission('matrix-complete.json',`RECHECK ${planHash}\n`);phase('LISTENERS_RECHECKED');
    await deadline(db.terminate(),10000,'SDK_STOP_TIMEOUT');await deleteApp(app);
    await deadline(new Promise((resolve,reject)=>{backend.once('close',resolve);if(!backend.kill('SIGTERM'))reject(Error('P8_CURRENT_RECOVERY_BACKEND_STOP'));}),10000,'BACKEND_STOP_TIMEOUT');
    phase('CLOSED');write('host-result.json',JSON.stringify({sourceVersion:C.version,accepted:true,finalSnapshotRecords:28,databasePersistence:false,ephemeralDatabaseEndsOnShutdown:true,deleteCalls:0,processShutdownProven:false})+'\n');
    process.stdout.write('P8_CURRENT_RECOVERY_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP\n');
  };
  await deadline(Promise.race([run(),fatal]),C.hostMs,'HOST_TIMEOUT');
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  main().then(()=>{process.exitCode=0;},()=>{process.stderr.write('P8_CURRENT_RECOVERY_HOST_FAILED|EVIDENCE_RETAINED\n');process.exit(1);});
}
