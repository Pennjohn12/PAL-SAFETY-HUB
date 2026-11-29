// Generated source, injected EventEmitter sockets and listener only.
// No native network hooks, actual sockets, processes or SDK execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {EventEmitter} from 'node:events';
import {prepareDocumentIntakeServerNetworkSource} from '../tools/package6-document-intake-runtime-network-source.mjs';
const prepared=prepareDocumentIntakeServerNetworkSource({startedAtMs:1800000000000});
const install=new Function('types',prepared.source.replace("import {types} from 'node:util';",'').replace('export function installDocumentIntakeServerNetworkGuard','function installDocumentIntakeServerNetworkGuard')+'\nreturn installDocumentIntakeServerNetworkGuard;')(types);
function fixture(){
  let connects=0,listens=0,syncs=0;
  class Socket extends EventEmitter{connect(){connects++;return this;}}
  class Server extends EventEmitter{listen(){listens++;return this;}}
  const never=()=>{throw Error('native operation must never execute');};
  function Resolver(){never();}Resolver.prototype.resolve=never;
  const dns={lookup:never,resolve:never,resolve4:never,reverse:never,lookupService:never,setServers:never,Resolver};
  const ports={net:{Socket,Server},tls:{connect:never,createSecureContext:never},dns,dnsPromises:{...dns},dgram:{createSocket:never},
    child:Object.fromEntries(['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork'].map(k=>[k,never])),workers:{Worker:never},
    global:{fetch:never},sync:()=>syncs++};
  const guard=install({ports,createServer:app=>{assert.equal(typeof app,'function');return new Server();}});
  return{ports,guard,counts:()=>({connects,listens,syncs}),listen(){const server=guard.createServer(()=>{});server.listen({host:'127.0.0.1',port:8099,exclusive:true});return server;}};
}
test('one owned listener and exact local Firestore connections require observed closure before restoration',async()=>{
  const f=fixture(),server=f.listen(),socket=new f.ports.net.Socket();socket.connect({host:'127.0.0.1',port:8095});
  assert.equal(f.counts().connects,1);assert.equal(f.counts().listens,1);assert.equal(f.guard.diagnostic().openSockets,1);
  assert.deepEqual(await f.ports.dnsPromises.lookup('127.0.0.1'),{address:'127.0.0.1',family:4});
  const inert=new f.ports.dns.Resolver();inert.cancel();
  socket.emit('close');server.emit('close');assert.equal(f.guard.assertComplete(),true);f.guard.close();
  assert.equal(f.guard.diagnostic().restored,true);assert.equal(f.guard.diagnostic().transportShutdownProven,false);
  assert.equal(prepared.manifest.connectPort,8095);assert.equal(prepared.manifest.listenerPort,8099);
});
test('foreign listeners redirects discovery storage and native child creation fail without dispatch',()=>{
  for(const action of [f=>new f.ports.net.Server().listen({host:'127.0.0.1',port:8099,exclusive:true}),
    f=>f.guard.createServer(()=>{}).listen({host:'0.0.0.0',port:8099,exclusive:true}),
    f=>new f.ports.net.Socket().connect({host:'127.0.0.1',port:9201}),f=>new f.ports.net.Socket().connect({host:'localhost',port:8095}),
    f=>new f.ports.net.Socket().connect({host:'127.0.0.1',port:8095,path:'pipe'}),f=>f.ports.global.fetch('http://127.0.0.1:8095'),
    f=>f.ports.tls.connect(),f=>f.ports.child.spawn(),f=>f.ports.dns.resolve4('example.invalid'),f=>new f.ports.dns.Resolver().resolve4('example.invalid')]){
    const f=fixture();assert.throws(()=>action(f),/DENIED/);assert.equal(f.counts().connects,0);assert.equal(f.counts().listens,0);
    assert.throws(f.guard.close,/DENIED/);assert.equal(f.guard.diagnostic().restored,true);
  }
});
test('unclosed owned transport cannot restore guards and repeated dispatch never reuses the same socket or listener',()=>{
  const f=fixture(),server=f.listen(),socket=new f.ports.net.Socket();socket.connect(8095,'127.0.0.1');
  assert.throws(f.guard.close,/DENIED/);assert.equal(f.guard.diagnostic().restorationAttempted,false);
  socket.emit('close');server.emit('close');assert.throws(f.guard.close,/DENIED/);assert.equal(f.guard.diagnostic().restored,true);
  const g=fixture(),s=new g.ports.net.Socket();s.connect(8095,'127.0.0.1');s.emit('close');assert.throws(()=>s.connect(8095,'127.0.0.1'),/DENIED/);
  assert.equal(g.counts().connects,1);assert.throws(g.guard.close,/DENIED/);
  const h=fixture(),listener=h.listen();assert.throws(()=>listener.listen({host:'127.0.0.1',port:8099,exclusive:true}),/DENIED/);
  listener.emit('close');assert.throws(h.guard.close,/DENIED/);assert.equal(h.counts().listens,1);
});
test('finite connection ceiling and foreign descriptor replacement remain terminal and never overwrite another owner',()=>{
  const f=fixture();for(let i=0;i<22;i++){const s=new f.ports.net.Socket();s.connect(8095,'127.0.0.1');s.emit('close');}
  assert.throws(()=>new f.ports.net.Socket().connect(8095,'127.0.0.1'),/DENIED/);assert.equal(f.counts().connects,22);assert.throws(f.guard.close,/DENIED/);
  const g=fixture(),foreign=()=>{};g.ports.global.fetch=foreign;assert.throws(g.guard.assertCurrent,/DENIED/);
  assert.throws(g.guard.close,/DENIED/);assert.equal(g.ports.global.fetch,foreign);assert.equal(g.guard.diagnostic().restored,false);
});
test('the generated network boundary wraps the actual complete server session until HTTP and database closure',async()=>{
  const file=new URL('./package6-document-intake-runtime-server-session.test.mjs',import.meta.url),raw=fs.readFileSync(file,'utf8');
  assert.equal(createHash('sha256').update(raw).digest('hex'),'69e37d1f3804db985a079266eb602eb5a24c96d6166ff3e65a5e2dd7245183ff');
  let prefix=raw.split('\ntest(')[0].replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(file.href));
  const cut=prefix.indexOf('const {setup:prepare}=await import(url(composite));');assert.ok(cut>0);prefix=prefix.slice(0,cut);
  const injected=fixture.toString().replace('function fixture(){','function fixture(Listener){')
    .replace('class Server extends EventEmitter{listen(){listens++;return this;}}','const Server=Listener;');
  const tail=`
  composite="import {types} from 'node:util';\\n"+composite;
  composite+=${JSON.stringify('\nconst install=new Function(\'types\','+JSON.stringify(prepared.source.replace("import {types} from 'node:util';",'').replace('export function installDocumentIntakeServerNetworkGuard','function installDocumentIntakeServerNetworkGuard')+'\nreturn installDocumentIntakeServerNetworkGuard;')+')(types);\n'+injected.replaceAll('fixture','networkFixture'))};
  composite=once(composite,'  const server=createDocumentIntakeRuntimeHttp({','  const network=networkFixture(Listener);\\n  const server=createDocumentIntakeRuntimeHttp({');
  composite=once(composite,'const express=()=>({disable(){},set(){},use:fn=>middleware.push(fn)});', 'const express=()=>Object.assign(()=>{},{disable(){},set(){},use:fn=>middleware.push(fn)});');
  composite=once(composite,"createServer:()=>new Listener(),assertScope:()=>allowed,", "createServer:network.guard.createServer,assertScope:()=>allowed&&network.guard.assertCurrent(),");
  composite=once(composite,"close(cb){events.push('http-close');cb();}","close(cb){events.push('http-close');this.emit('close');cb();}");
  composite=once(composite,'return{x,contract,server,events,apps,calls:', 'return{x,contract,server,events,apps,network,calls:');
  const {setup:prepare}=await import(url(composite));export {prepare};`;
  const {prepare}=await import('data:text/javascript;base64,'+Buffer.from(prefix+tail).toString('base64'));
  const s=await prepare();await s.run();await s.server.validate();await s.server.close();
  assert.equal(s.network.guard.assertComplete(),true);s.network.guard.close();
  assert.equal(s.network.guard.diagnostic().restored,true);assert.equal(s.network.guard.diagnostic().listenerClosed,true);
  assert.equal(s.x.controller.diagnostic().terminated,true);assert.equal(s.x.descriptorCloses(),1);
});
