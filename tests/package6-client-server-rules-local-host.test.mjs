import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {buildClientServerRulesCompatibility} from '../tools/package6-client-server-rules-compatibility.mjs';
import {LOCAL_RULES as C,LOCAL_SOURCE_FILES,requireLocalPlan,firestoreArguments,storageArguments,matrixArguments,
  allowedChild,allowedConnect,allowedListen,literalLoopbackLookup,literalLoopbackLookupPromise,runPairedLifecycle} from '../tools/package6-client-server-rules-local-host-source.mjs';
const plan={java:'C:/cached/java.exe',node:'C:/cached/node.exe',firestoreJar:'C:/cached/firestore.jar',storageJar:'C:/cached/storage.jar',matrix:C.repo+'/tests/security-emulator/package6-client-server-rules.emulator.test.mjs'};
test('exact children only, no changed flags, shell command or executable',()=>{
  for(const args of [firestoreArguments(plan),storageArguments(plan)])assert.equal(allowedChild(plan,plan.java,args),true);
  assert.equal(allowedChild(plan,plan.node,matrixArguments(plan)),true);
  assert.equal(allowedChild(plan,plan.java,[...storageArguments(plan),'--download']),false);
  assert.equal(allowedChild(plan,'C:/other/java.exe',storageArguments(plan)),false);
  assert.equal(allowedChild(plan,plan.node,['--eval','evil()']),false);
  assert.deepEqual(firestoreArguments(plan).filter((value,index,array)=>array[index-1]==='--webchannel_port'),['8098']);
});
test('only fixed loopback transports; only Storage listener in Node host',()=>{
  for(const port of [8097,8098,9151,9201])assert.equal(allowedConnect({host:'127.0.0.1',port}),true);
  for(const host of ['localhost','::1','0.0.0.0','storage.googleapis.com',undefined])assert.equal(Boolean(allowedConnect({host,port:9201})),false);
  assert.equal(allowedConnect({host:'127.0.0.1',port:443}),false);
  assert.equal(allowedConnect({host:'127.0.0.1',port:9201,path:'\\\\.\\pipe\\other'}),false);
  assert.equal(allowedListen({host:'127.0.0.1',port:9201,fd:4}),false);
  assert.equal(allowedListen({host:'127.0.0.1',port:9201}),true);
  assert.equal(allowedListen({host:'127.0.0.1',port:8097}),false);
});
function model(failAt){
  const calls=[];const ports={};
  for(const key of ['verify','startFirestore','readyFirestore','createStorage','startStorage','readyStorage','matrix','closeStorage','closeFirestore','proveStopped']){
    ports[key]=async()=>{calls.push(key);if(key===failAt)throw Error('injected:'+key);return key==='matrix'?0:{id:key};};
  }return {ports,calls};
}
test('literal loopback DNS adapter supports Node listen without native DNS',async()=>{
  const call=(options)=>new Promise((resolve,reject)=>literalLoopbackLookup('127.0.0.1',options,(error,...values)=>error?reject(error):resolve(values)));
  assert.deepEqual(await call({}),['127.0.0.1',4]);
  assert.deepEqual(await call({all:true}),[[{address:'127.0.0.1',family:4}]]);
  assert.deepEqual(await new Promise(resolve=>literalLoopbackLookup('127.0.0.1',(...args)=>resolve(args))),[null,'127.0.0.1',4]);
  assert.deepEqual(await literalLoopbackLookupPromise('127.0.0.1'),{address:'127.0.0.1',family:4});
  assert.deepEqual(await literalLoopbackLookupPromise('127.0.0.1',{all:true}),[{address:'127.0.0.1',family:4}]);
  for(const host of ['localhost','::1','0.0.0.0','example.invalid']){
    assert.throws(()=>literalLoopbackLookup(host,()=>{}),/DNS_DENIED/);
    await assert.rejects(literalLoopbackLookupPromise(host),/DNS_DENIED/);
  }
});
test('paired start, matrix, exact close and proof order without recursive persistence deletion',async()=>{
  const {ports,calls}=model();const result=await runPairedLifecycle(ports);
  assert.deepEqual(calls,['verify','startFirestore','readyFirestore','createStorage','startStorage','readyStorage','verify','matrix','closeStorage','closeFirestore','proveStopped']);
  assert.equal(result.persistence,'RETAINED');
});
test('compile/start failure still closes constructed Storage and Firestore',async()=>{
  const {ports,calls}=model('startStorage');await assert.rejects(runPairedLifecycle(ports),/injected:startStorage/);
  assert.deepEqual(calls.slice(-3),['closeStorage','closeFirestore','proveStopped']);assert.equal(calls.includes('matrix'),false);
});
test('matrix failure preserves failure and closes both engines',async()=>{
  const {ports,calls}=model('matrix');await assert.rejects(runPairedLifecycle(ports),/injected:matrix/);
  assert.deepEqual(calls.slice(-3),['closeStorage','closeFirestore','proveStopped']);
});
test('uncertain Storage stop does not skip Firestore close or become pass',async()=>{
  const {ports,calls}=model('closeStorage');await assert.rejects(runPairedLifecycle(ports),/SHUTDOWN_UNCERTAIN/);
  assert.deepEqual(calls.slice(-3),['closeStorage','closeFirestore','proveStopped']);
});
test('failure before resources does not invent cleanup authority',async()=>{
  const {ports,calls}=model('verify');await assert.rejects(runPairedLifecycle(ports),/injected:verify/);
  assert.deepEqual(calls,['verify','proveStopped']);
});
test('malformed or broadened plans fail before effects',()=>{
  for(const p of [null,{}, {...plan,project:'production'}, {...plan,matrixMs:120001}])assert.throws(()=>requireLocalPlan(p),/P6_LOCAL_PLAN/);
});
test('snapshot-bound plan accepts exact rules and rejects changed rules or duplicate pins',()=>{
  const snapshot=buildClientServerRulesCompatibility();
  const exact={...plan,schemaVersion:1,project:C.project,root:C.root,version:C.version,
    ports:{firestore:8097,webchannel:8098,websocket:9151,storage:9201},matrixMs:120000,supervisorMs:240000,
    cliEntry:'C:/Users/JVPAN/.cache/firebase/tools/lib/node_modules/firebase-tools/lib/emulator/storage/index.js',
    registryEntry:'C:/Users/JVPAN/.cache/firebase/tools/lib/node_modules/firebase-tools/lib/emulator/registry.js',
    rules:{firestore:snapshot.rules,storage:snapshot.storage}};
  exact.files=['node','java','firestoreJar','storageJar','cliEntry','registryEntry','matrix'].map(key=>({path:exact[key],bytes:1,sha256:'a'.repeat(64)}));
  for(const name of LOCAL_SOURCE_FILES)if(!exact.files.some(pin=>pin.path===C.repo+'/'+name))exact.files.push({path:C.repo+'/'+name,bytes:1,sha256:'a'.repeat(64)});
  assert.equal(requireLocalPlan(exact),exact);
  assert.throws(()=>requireLocalPlan({...exact,files:exact.files.filter(pin=>!pin.path.endsWith('-network.mjs'))}),/P6_LOCAL_LOCAL_SOURCE_PIN/);
  assert.throws(()=>requireLocalPlan({...exact,rules:{...exact.rules,storage:exact.rules.storage+'\n'}}),/P6_LOCAL_RULES/);
  assert.throws(()=>requireLocalPlan({...exact,files:[...exact.files,exact.files[0]]}),/P6_LOCAL_FILE_PIN/);
});
test('source-only runtime policy retains no-download and no-bulk-delete contracts',()=>{
  const host=fs.readFileSync(new URL('../tools/package6-client-server-rules-local-host.mjs',import.meta.url),'utf8');
  const supervisor=fs.readFileSync(new URL('../tools/package6-client-server-rules-local-run.ps1',import.meta.url),'utf8');
  assert.match(host,/auto_download:false/);assert.match(host,/BULK_STOP_FORBIDDEN/);
  assert.match(host,/dns\.Resolver=function\(\)\{return fail\('DNS_RESOLVER_DENIED'\)/);
  assert.match(host,/workers\.Worker=function\(\)\{return fail\('WORKER_DENIED'\)/);
  assert.doesNotMatch(host,/await instance\.stop\(/);assert.doesNotMatch(supervisor,/Stop-Process|taskkill|Remove-Item/);
  assert.ok(supervisor.indexOf('$job.Assign($process.Handle)')<supervisor.indexOf('$process.StandardInput.Write'));
  assert.match(supervisor,/Environment\.Clear\(\)/);assert.match(supervisor,/JOB_REMAINS/);
});
