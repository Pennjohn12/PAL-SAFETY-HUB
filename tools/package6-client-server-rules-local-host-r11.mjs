// PREPARED ONLY. Requires exact separately approved supervisor + plan. Never run as a probe.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import dgram from 'node:dgram';
import cp from 'node:child_process';
import workers from 'node:worker_threads';
import Module,{createRequire,syncBuiltinESMExports,registerHooks} from 'node:module';
import {fileURLToPath} from 'node:url';
import {once} from 'node:events';
import {LOCAL_RULES as C,digest,normalize,requireLocalPlan,firestoreArguments,storageArguments,matrixArguments,
  allowedChild,allowedConnect,allowedListen,literalLoopbackLookup,literalLoopbackLookupPromise,runPairedLifecycle,
  registerOwnedStorage,assertPairedRegistry,clearOwnedStorage} from './package6-client-server-rules-local-host-source-r11.mjs';
const fail=reason=>{throw Error('P6_LOCAL_'+reason);};
const cliCache='C:/Users/JVPAN/.cache/firebase/tools/lib/node_modules/';
function plainFile(name){
  for(let part=path.resolve(name);;part=path.dirname(part)){
    if(fs.lstatSync(part).isSymbolicLink())fail('REPARSE');
    if(path.dirname(part)===part)break;
  }
  const stat=fs.lstatSync(name);if(!stat.isFile())fail('FILE');return stat;
}
function verifyFile(pin){const stat=plainFile(pin.path);if(stat.size!==pin.bytes||digest(fs.readFileSync(pin.path))!==pin.sha256)fail('PIN:'+pin.path);}
function writeNew(name,value){fs.writeFileSync(name,value,{flag:'wx'});}
async function deadline(promise,ms,label){let timer;try{return await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('P6_LOCAL_'+label)),ms);})]);}finally{clearTimeout(timer);}}
function supervisorLine(){return new Promise((resolve,reject)=>{
  let text='';const clean=()=>{process.stdin.off('data',data);process.stdin.off('end',end);process.stdin.pause();};
  const end=()=>{clean();reject(Error('P6_LOCAL_NO_SUPERVISOR'));};
  const data=chunk=>{text+=chunk;if(text.length>100){clean();reject(Error('P6_LOCAL_HANDSHAKE_CAP'));}
    else if(text.includes('\n')){clean();resolve(text);}};
  process.stdin.setEncoding('utf8');process.stdin.on('data',data);process.stdin.on('end',end);process.stdin.resume();
});}

// This inventory is callable only as an explicit read-only source-preparation step.
// It does not resolve/evaluate any external module or claim upstream attestation.
export function inventoryInstalledStorageSource(root='C:/Users/JVPAN/.cache/firebase/tools/lib/node_modules'){
  const entries=[];let bytes=0;
  function walk(directory){
    for(const item of fs.readdirSync(directory,{withFileTypes:true})){
      const name=path.join(directory,item.name);if(item.isSymbolicLink())fail('CLI_LINK');
      if(item.isDirectory())walk(name);
      else if(item.isFile()&&/\.(?:js|cjs|mjs|json|node)$/.test(item.name)){
        const stat=fs.lstatSync(name);if(!stat.isFile()||stat.isSymbolicLink())fail('CLI_FILE');
        bytes+=stat.size;if(bytes>536870912||entries.length>=20000)fail('CLI_INVENTORY_CAP');
        entries.push({path:normalize(name),bytes:stat.size,sha256:digest(fs.readFileSync(name))});
      }
    }
  }
  // Validate root/ancestors once; walk checks each descendant without following links.
  for(let cursor=path.resolve(root);;cursor=path.dirname(cursor)){
    if(fs.lstatSync(cursor).isSymbolicLink())fail('CLI_LINK');if(path.dirname(cursor)===cursor)break;
  }
  walk(root);return entries.sort((a,b)=>a.path.localeCompare(b.path));
}
export async function main(){
  if(process.argv.length!==4||process.env.PAL_APPROVED_P6_SAME_VERSION_RULES!=='CONTROL_ROOM_ONE_RUN')fail('APPROVAL');
  const [planPath,planHash]=process.argv.slice(2);plainFile(planPath);
  const bytes=fs.readFileSync(planPath);if(bytes.length>8388608||digest(bytes)!==planHash)fail('PLAN_HASH');
  const plan=requireLocalPlan(JSON.parse(bytes));
  if(normalize(process.execPath)!==plan.node||normalize(process.cwd())!==C.root||normalize(os.tmpdir())!==C.root+'/temp')fail('ENV');
  // The parent assigns this process to its private Windows Job before sending GO.
  const go=await deadline(supervisorLine(),10000,'HANDSHAKE_TIMEOUT');
  if(go!==`GO ${planHash}\n`)fail('HANDSHAKE');
  // The cache inventory can include unused siblings. Every actual CJS/ESM load
  // is hash-checked at resolution below; do not hash unrelated cache twice.
  const verifyInputs=()=>{for(const pin of plan.files)if(!pin.path.startsWith(cliCache)||[plan.cliEntry,plan.registryEntry].includes(pin.path))verifyFile(pin);};
  verifyInputs();
  for(const name of ['firestore','storage'])writeNew(C.root+'/candidate/'+name+'.p6.rules',plan.rules[name]);
  const pinByPath=new Map(plan.files.map(pin=>[normalize(pin.path).toLowerCase(),pin]));
  const nativeSpawn=cp.spawn,children=[],originalLoad=Module._load,originalResolve=Module._resolveFilename;
  const capture=(child,label)=>{
    const record={label,pid:child.pid,spawnfile:child.spawnfile,spawnargs:child.spawnargs,startedAt:new Date().toISOString()};
    fs.appendFileSync(C.root+'/children.jsonl',JSON.stringify(record)+'\n');children.push(child);
    for(const [stream,side] of [[child.stdout,'stdout'],[child.stderr,'stderr']]){
      let total=0;stream?.on('data',chunk=>{total+=chunk.length;if(total>C.streamBytes)fail('CHILD_OUTPUT_CAP');
        // Rules protocol stdout remains consumed by the upstream runtime as well.
        fs.appendFileSync(C.root+'/'+label+'.'+side,chunk);});
    }
    child.once('error',error=>{throw error;});return child;
  };
  let firestoreStarts=0,storageStarts=0,matrixStarts=0;
  cp.spawn=function(binary,args=[],options={}){
    // cross-spawn uses PATH only for the known Java command. No shell fallback.
    if(binary==='java')binary=plan.java;
    if(!allowedChild(plan,binary,args)||options.shell)fail('CHILD_DENIED');
    let label;
    if(JSON.stringify(args)===JSON.stringify(firestoreArguments(plan))){if(firestoreStarts++)fail('RETRY');label='firestore';}
    else if(JSON.stringify(args)===JSON.stringify(storageArguments(plan))){if(storageStarts++)fail('RETRY');label='storage-rules';}
    else {if(matrixStarts++)fail('RETRY');label='matrix';}
    return capture(nativeSpawn(binary,args,{...options,shell:false,windowsHide:true,cwd:C.root,env:process.env}),label);
  };
  for(const name of ['exec','execFile','execSync','execFileSync','spawnSync','fork'])cp[name]=()=>fail('CHILD_API_DENIED');
  const socketConnect=net.Socket.prototype.connect;
  net.Socket.prototype.connect=function(...args){
    let opts=args[0];if(Array.isArray(opts))opts=opts[0];
    if(typeof opts==='number')opts={port:opts,host:typeof args[1]==='string'?args[1]:'localhost'};
    if(!allowedConnect(opts))fail('NETWORK_DENIED');return socketConnect.apply(this,args);
  };
  const listen=net.Server.prototype.listen;
  net.Server.prototype.listen=function(...args){
    const opts=typeof args[0]==='object'?args[0]:{port:args[0],host:args[1]};
    if(!allowedListen(opts))fail('LISTENER_DENIED');return listen.apply(this,args);
  };
  tls.connect=()=>fail('TLS_DENIED');
  tls.createSecureContext=()=>fail('TLS_DENIED');
  dgram.createSocket=()=>fail('UDP_DENIED');
  workers.Worker=function(){return fail('WORKER_DENIED');};
  for(const object of [dns,dns.promises])for(const name of Object.keys(object)){
    if(/^(lookup|resolve|reverse)/.test(name)&&typeof object[name]==='function')object[name]=()=>fail('DNS_DENIED');
  }
  dns.lookup=literalLoopbackLookup;dns.promises.lookup=literalLoopbackLookupPromise;
  dns.Resolver=function(){return fail('DNS_RESOLVER_DENIED');};
  dns.promises.Resolver=function(){return fail('DNS_RESOLVER_DENIED');};
  globalThis.fetch=()=>Promise.reject(Error('P6_LOCAL_FETCH_DENIED'));
  // Node22.23.2 synchronous hooks cover CJS and ESM, including dynamic imports.
  registerHooks({resolve(specifier,context,nextResolve){
    const result=nextResolve(specifier,context);if(result.url.startsWith('node:'))return result;
    if(!result.url.startsWith('file:'))fail('MODULE_PROTOCOL');
    const resolved=fileURLToPath(result.url),pin=pinByPath.get(normalize(resolved).toLowerCase());
    if(!pin||resolved.endsWith('.node'))fail('UNPINNED_MODULE:'+resolved);verifyFile(pin);return result;
  }});
  Module._load=function(request,parent,isMain){
    const resolved=originalResolve.call(this,request,parent,isMain);
    if(!Module.isBuiltin(resolved)){
      const pin=pinByPath.get(normalize(resolved).toLowerCase());if(!pin||resolved.endsWith('.node'))fail('UNPINNED_MODULE:'+resolved);
      verifyFile(pin);
    }
    return originalLoad.call(this,request,parent,isMain);
  };
  syncBuiltinESMExports();
  const require=createRequire(import.meta.url);
  const {StorageEmulator}=require(plan.cliEntry),{EmulatorRegistry}=require(plan.registryEntry);
  if(EmulatorRegistry.listRunning().length)fail('REGISTRY_NOT_EMPTY');
  let storageInstance,matrixChild,matrixQuiescent=false;
  const waitPort=async(port)=>{
    const until=Date.now()+30000;
    while(Date.now()<until){
      if(await new Promise(resolve=>{const socket=net.connect({host:C.host,port});socket.setTimeout(200);
        socket.once('connect',()=>{socket.destroy();resolve(true);});socket.once('error',()=>resolve(false));socket.once('timeout',()=>{socket.destroy();resolve(false);});}))return;
      await new Promise(resolve=>setTimeout(resolve,100));
    }fail('READINESS_TIMEOUT');
  };
  async function stopChild(child){
    if(child.exitCode!==null||child.signalCode!==null)return;
    const exited=once(child,'exit');child.kill('SIGTERM');await deadline(exited,10000,'CHILD_STOP_TIMEOUT');
  }
  const result=await deadline(runPairedLifecycle({
    verify:async()=>{verifyInputs();
      for(const [name,hash] of [['firestore',C.firestoreRules],['storage',C.storageRules]]){
        const namePath=C.root+'/candidate/'+name+'.p6.rules';plainFile(namePath);if(digest(fs.readFileSync(namePath))!==hash)fail('RULES_PIN');}},
    startFirestore:async()=>cp.spawn(plan.java,firestoreArguments(plan),{stdio:['ignore','pipe','pipe']}),
    readyFirestore:async()=>{await waitPort(C.firestore);await waitPort(C.webchannel);await waitPort(C.websocket);
      EmulatorRegistry.set('firestore',{getInfo:()=>({name:'firestore',host:C.host,port:C.firestore})});},
    createStorage:async()=>{
      storageInstance=new StorageEmulator({projectId:C.project,host:C.host,port:C.storage,auto_download:false,
        rules:{name:C.root+'/candidate/storage.p6.rules',content:fs.readFileSync(C.root+'/candidate/storage.p6.rules','utf8')}});
      // Guard against upstream error handlers ever invoking destructive stop().
      storageInstance.stop=()=>Promise.reject(Error('P6_LOCAL_BULK_STOP_FORBIDDEN'));
      return storageInstance;
    },
    startStorage:async instance=>{registerOwnedStorage(EmulatorRegistry,instance);
      await instance.start();if(!instance.rulesManager.getRuleset())fail('STORAGE_RULES_COMPILE');},
    readyStorage:async()=>{await waitPort(C.storage);
      const permission=supervisorLine();
      writeNew(C.root+'/engines-ready.json',JSON.stringify({hostPid:process.pid,ports:[8097,8098,9151,9201]})+'\n');
      if(await deadline(permission,15000,'LISTENER_OWNERSHIP_TIMEOUT')!==`READY ${planHash}\n`)fail('LISTENER_OWNERSHIP');},
    matrix:async()=>{
      assertPairedRegistry(EmulatorRegistry,storageInstance);
      const child=matrixChild=cp.spawn(plan.node,matrixArguments(plan),{stdio:['ignore','pipe','pipe']});
      const [code]=await deadline(once(child,'close'),C.matrixMs,'MATRIX_TIMEOUT');
      matrixQuiescent=Number.isInteger(code);
      if(code===0){
        const output=fs.readFileSync(C.root+'/matrix.stdout','utf8');
        for(const marker of ['P6_SAME_VERSION_FIRESTORE_CASES_258_PRIOR_R09_REUSED','P6_SAME_VERSION_STORAGE_CASES_488_PASS',
          'P6_SAME_VERSION_CURRENT_PAGE_FLOWS_5_ALLOW_2_DENY_1_SIGNED_OUT_PASS','P6_SAME_VERSION_SNAPSHOT_POSTFLIGHT_PASS',
          'P6_SAME_VERSION_EXACT_FIXTURE_CLEANUP_PASS'])if(!output.includes(marker))fail('MATRIX_RECEIPT');
      }return code;
    },
    postMatrix:async()=>{
      const permission=supervisorLine();
      writeNew(C.root+'/matrix-complete.json',JSON.stringify({hostPid:process.pid,matrixComplete:true})+'\n');
      if(await deadline(permission,15000,'LISTENER_RECHECK_TIMEOUT')!==`RECHECK ${planHash}\n`)fail('LISTENER_RECHECK');
    },
    quiesceMatrix:async()=>{
      // A killed runner alone cannot prove its isolated --test child has stopped.
      // Exit the host and let the supervisor terminate the entire owned Job.
      if(matrixChild&&!matrixQuiescent)fail('MATRIX_JOB_STOP_REQUIRED');
    },
    closeStorage:async instance=>{
      const errors=[];
      for(const operation of [()=>instance.rulesManager.stop(),()=>instance._rulesRuntime.stop(),()=>instance.destroyServer?.()]){
        try{await deadline(Promise.resolve().then(operation),10000,'STORAGE_STOP_TIMEOUT');}catch(error){errors.push(error.message);}}
      try{clearOwnedStorage(EmulatorRegistry,instance);}catch(error){errors.push(error.message);}
      if(errors.length)fail('STORAGE_STOP:'+errors.join(','));
    },
    closeFirestore:async child=>{EmulatorRegistry.clear('firestore');await stopChild(child);},
    proveStopped:async()=>{for(const child of children)if(child.exitCode===null&&child.signalCode===null)fail('CHILD_REMAINS');}
  }),C.hostMs,'HOST_TIMEOUT');
  writeNew(C.root+'/host-result.json',JSON.stringify(result,null,2)+'\n');
  console.log('P6_LOCAL_PAIRED_HOST_PASS|SYNTHETIC_ONLY|PERSISTENCE_RETAINED');
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  main().then(()=>process.exit(0),error=>{console.error(error.message);process.exit(1);});
}
