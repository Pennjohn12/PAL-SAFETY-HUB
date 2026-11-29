// New entry + actual prepared worker/IPC/network, with memory SDK and ports only.
// No native hook, SDK import, output file, subprocess, socket or emulator.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {EventEmitter} from 'node:events';
import {prepareDocumentServerClientEntrySource} from '../tools/package6-document-server-client-entry-source.mjs';
import {runDocumentServerClientWorker} from '../tools/package6-document-server-client-worker-source.mjs';
import {createDocumentServerClientWorkerIpc} from '../tools/package6-document-server-client-worker-ipc.mjs';
import {assertDocumentClientDefaultsAbsent} from '../tools/package6-document-server-client-native-source.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
// Reuse only the earlier memory SDK fixture, not its registered test methods.
const fixtureFile=new URL('./package6-document-server-client-worker-source.test.mjs',import.meta.url);
const fixtureBytes=fs.readFileSync(fixtureFile);
assert.equal(hash(fixtureBytes),'55d5496b4e41480cb1613461e310c83216c1bca20e14f279eaa68c63801f8849');
const prefix=fixtureBytes.toString().split('\ntest(')[0].replace(/from '\.\.\/tools\/([^']+)'/g,
  (_,name)=>`from '${new URL('../tools/'+name,import.meta.url).href}'`);
const {fixture}=await import('data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {fixture};').toString('base64'));
function compile(prepared,source){
  const network=prepared.files['client-network.mjs'].replace("import {types} from 'node:util';",'')
    .replace('export function installDocumentServerClientNetworkGuard','function installDocumentServerClientNetworkGuard');
  const install=new Function('types',network+'\nreturn installDocumentServerClientNetworkGuard;')(types);
  const entry=prepared.files['client-entry.mjs'];
  assert.equal((entry.match(/^import .+;$/gm)??[]).length,5);
  return new Function('types','runDocumentServerClientWorker','createDocumentServerClientWorkerIpc',
    'prepareDocumentServerClientNativeSource','assertDocumentClientDefaultsAbsent','installDocumentServerClientNetworkGuard',
    entry.replace(/^import .+;$/gm,'').replace('export async function runDocumentServerClientEntry','async function runDocumentServerClientEntry')+
      '\nreturn runDocumentServerClientEntry;')(
    types,runDocumentServerClientWorker,createDocumentServerClientWorkerIpc,()=>source,assertDocumentClientDefaultsAbsent,install);
}
function setup(options={}){
  const x=fixture(options),{startedAtMs,nonce,global}=x.input,prepared=prepareDocumentServerClientEntrySource({startedAtMs,nonce});
  const events=[],reports=[],imports=new WeakSet(),load=x.input.importModule;
  global.fetch=async()=>{events.push('fetch');return {status:200};};
  x.input.importModule=async url=>{
    const module=await load(url);
    if(module.httpsCallable&&!imports.has(module)){
      imports.add(module);const callable=module.httpsCallable;
      module.httpsCallable=(service,route,...args)=>{
        const invoke=callable(service,route,...args);
        return async data=>{await global.fetch('http://127.0.0.1:8099/pal-safety-hub-staging/us-central1/'+route,
          {method:'POST',body:JSON.stringify({data}),headers:{'Content-Type':'application/json'}});return invoke(data);};
      };
    }
    return module;
  };
  const forbidden=()=>{throw Error('native operation must not run');};
  function Socket(){}Socket.prototype.connect=forbidden;
  function Server(){}Server.prototype.listen=forbidden;
  const dns={Resolver:forbidden,lookup:forbidden,resolve4:forbidden,reverse:forbidden,setServers:forbidden};
  const ports={net:{Socket,Server},tls:{connect:forbidden,createSecureContext:forbidden},dns,dnsPromises:{...dns},dgram:{createSocket:forbidden},
    child:Object.fromEntries(['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork'].map(k=>[k,forbidden])),
    workers:{Worker:forbidden},global,sync:()=>events.push('sync')};
  const channel=new EventEmitter();channel.connected=true;
  channel.send=(encoded,callback)=>{events.push('send');queueMicrotask(async()=>{
    callback();const response=await x.input.ipc.request(encoded);channel.emit('message',response);
  });return true;};
  channel.disconnect=()=>{events.push('disconnect');channel.connected=false;queueMicrotask(()=>channel.emit('disconnect'));};
  const association={nonce,startedAtMs,processId:12345};
  const input={processId:12345,assertOwnedProcess(actual){assert.deepEqual(actual,association);events.push('owned');return true;},
    ports,channel,global,env:{},now:x.input.now,setTimer:setTimeout,clearTimer:clearTimeout,
    registerHooks:x.input.registerHooks,importModule:x.input.importModule,
    async writeResult(encoded){assert.equal(channel.connected,false);assert.equal(channel.listenerCount('message'),0);
      events.push('report');reports.push(JSON.parse(encoded));return {written:true,bytes:Buffer.byteLength(encoded)};}};
  return {x,prepared,events,reports,input,run:compile(prepared,x.input.source),originalFetch:global.fetch};
}
test('entry source binds two generated files and rejects invalid scope without execution',()=>{
  assert.throws(()=>prepareDocumentServerClientEntrySource({startedAtMs:-1,nonce:'a'.repeat(32)}));
  assert.throws(()=>prepareDocumentServerClientEntrySource({startedAtMs:1,nonce:'bad'}));
  const p=prepareDocumentServerClientEntrySource({startedAtMs:1800000000000,nonce:'a'.repeat(32)});
  for(const row of p.manifest.generatedFiles){assert.equal(hash(p.files[row.name]),row.sha256);assert.equal(Buffer.byteLength(p.files[row.name]),row.bytes);}
  assert.equal(p.manifest.finalChannel,'ONE_SUPERVISOR_OWNED_STDOUT_WRITE_AFTER_IPC_CLOSE');
  assert.equal(p.manifest.executionReady,false);assert.equal(p.manifest.nativeQualified,false);
});
test('complete entry joins actual prepared worker IPC network and writes one associated final report',async()=>{
  const s=setup(),report=await s.run(s.input);
  assert.equal(s.events.filter(v=>v==='fetch').length,8);assert.equal(s.events.filter(v=>v==='send').length,8);
  assert.equal(s.reports.length,1);assert.deepEqual(report,s.reports[0]);
  assert.equal(report.state,'COMPLETED_SOURCE_CONTRACT');assert.equal(report.pairedReceipts,8);
  assert.equal(report.ipcClosed,true);assert.equal(report.networkRestored,true);assert.equal(report.nativeQualified,false);
  assert.equal(report.processShutdownProven,false);assert.equal(s.input.global.fetch,s.originalFetch);
  assert.ok(s.events.indexOf('disconnect')<s.events.indexOf('report'));
  await assert.rejects(s.run(s.input),/ALREADY_INVOKED/);assert.equal(s.reports.length,1);
});
test('worker rejection still closes owned IPC and restores guard before bounded failure report',async()=>{
  const s=setup({extraComponent:true});await assert.rejects(s.run(s.input),/ENTRY_FAILED/);
  assert.equal(s.events.filter(v=>v==='fetch').length,0);assert.equal(s.reports.length,1);
  assert.equal(s.reports[0].state,'FAILED');assert.equal(s.reports[0].phase,'WORKER');
  assert.equal(s.reports[0].ipcClosed,true);assert.equal(s.reports[0].networkRestored,true);
  assert.equal(s.input.global.fetch,s.originalFetch);assert.equal(s.x.apps.size,0);
});
test('unowned entry cannot install or report; uncertain final write never retries',async()=>{
  const blocked=setup();blocked.input.assertOwnedProcess=()=>false;
  await assert.rejects(blocked.run(blocked.input),/OWNERSHIP/);
  assert.equal(blocked.events.length,0);assert.equal(blocked.input.global.fetch,blocked.originalFetch);
  const s=setup();let writes=0;s.input.writeResult=async()=>{writes++;throw Error('uncertain stdout acknowledgement');};
  await assert.rejects(s.run(s.input),/REPORT_UNCERTAIN/);assert.equal(writes,1);
  assert.equal(s.input.channel.connected,false);assert.equal(s.input.global.fetch,s.originalFetch);
  await assert.rejects(s.run(s.input),/ALREADY_INVOKED/);assert.equal(writes,1);
});
