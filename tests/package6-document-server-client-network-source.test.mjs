// Generated code and injected ports only. No native hook installation/network/SDK.
import test from 'node:test';
import assert from 'node:assert/strict';
import {types} from 'node:util';
import {createHash} from 'node:crypto';
import {prepareDocumentServerClientNetworkSource} from '../tools/package6-document-server-client-network-source.mjs';
import {createDocumentServerClientIntakeFixture} from '../tools/package6-document-server-client-intake-fixture.mjs';
const startedAtMs=1800000000000;
const prepared=prepareDocumentServerClientNetworkSource({startedAtMs});
const install=new Function('types',prepared.source.replace("import {types} from 'node:util';",'').replace('export function installDocumentServerClientNetworkGuard','function installDocumentServerClientNetworkGuard')+'\nreturn installDocumentServerClientNetworkGuard;')(types);
const {cases}=createDocumentServerClientIntakeFixture({startedAtMs});
const request=row=>['http://127.0.0.1:8099/pal-safety-hub-staging/us-central1/'+row.route,{method:'POST',body:JSON.stringify({data:row.data}),headers:{'Content-Type':'application/json'}}];
function fake(fetch){
  let sockets=0,syncs=0;function Socket(){}Socket.prototype.connect=function(){sockets++;return this;};
  function Server(){}Server.prototype.listen=()=>{throw Error('native listen must not execute');};
  const never=()=>{throw Error('native forbidden method executed');};
  function Resolver(){return never();}
  const dns={lookup:never,resolve:never,resolve4:never,reverse:never,lookupService:never,setServers:never,Resolver};
  const dnsPromises={...dns};
  const ports={net:{Socket,Server},tls:{connect:never,createSecureContext:never},dns,dnsPromises,dgram:{createSocket:never},
    child:Object.fromEntries(['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork'].map(k=>[k,never])),workers:{Worker:never},
    global:{fetch:fetch??(async()=>({status:200}))},sync:()=>syncs++};
  return {ports,sockets:()=>sockets,syncs:()=>syncs};
}
test('generated source binds eight exact native fetch requests, loopback transport and owned restoration',async()=>{
  const observed=[];let ports;
  const f=fake(async(url,options)=>{
    observed.push([url,options]);const socket=new ports.net.Socket();
    socket.connect({host:'127.0.0.1',port:8099,path:undefined,fd:undefined,lookup:undefined});
    assert.deepEqual(await ports.dnsPromises.lookup('127.0.0.1'),{address:'127.0.0.1',family:4});
    return {status:observed.length>=4?403:200};
  });ports=f.ports;
  const originalFetch=Object.getOwnPropertyDescriptor(ports.global,'fetch'),originalConnect=Object.getOwnPropertyDescriptor(ports.net.Socket.prototype,'connect');
  const guard=install({ports}),saved=ports.global.fetch;
  for(const row of cases){assert.equal(guard.assertCurrent(),true);await ports.global.fetch(...request(row));}
  assert.equal(guard.assertComplete(),true);assert.equal(observed.length,8);assert.equal(f.sockets(),8);
  for(const [url,opts]of observed){assert.equal(opts.redirect,'error');assert.deepEqual(Object.keys(opts).sort(),['body','headers','method','redirect']);}
  guard.close();assert.deepEqual(Object.getOwnPropertyDescriptor(ports.global,'fetch'),originalFetch);
  assert.deepEqual(Object.getOwnPropertyDescriptor(ports.net.Socket.prototype,'connect'),originalConnect);
  assert.equal(guard.diagnostic().restored,true);assert.equal(guard.diagnostic().transportShutdownProven,false);
  await assert.rejects(saved(...request(cases[0])),/DENIED/);
  assert.equal(prepared.manifest.sourceSha256,createHash('sha256').update(prepared.source).digest('hex'));
});
test('request drift, accessors, proxies, unauthorized headers and extra options fail without sending',async()=>{
  const attacks=[
    ([url,o])=>[url+'?x',o],([url,o])=>[url.replace('127.0.0.1','localhost'),o],([url,o])=>[url,{...o,method:'GET'}],
    ([url,o])=>[url,{...o,body:'{}'}],([url,o])=>[url,{...o,headers:{...o.headers,Authorization:'Bearer synthetic'}}],
    ([url,o])=>[url,{...o,headers:{...o.headers,'X-Firebase-AppCheck':'synthetic'}}],([url,o])=>[url,{...o,redirect:'follow'}],
    ([url,o])=>[url,Object.defineProperty({...o},'body',{get(){throw Error('getter executed');}})],
    ([url,o])=>[url,new Proxy(o,{ownKeys(){throw Error('proxy trap executed');}})],
    ([url,o])=>[url,{...o,headers:new Proxy(o.headers,{get(){throw Error('proxy trap executed');}})}]
  ];
  for(const attack of attacks){let sends=0;const {ports}=fake(async()=>{sends++;return {};});const guard=install({ports});
    await assert.rejects(ports.global.fetch(...attack(request(cases[0]))),/DENIED/);assert.equal(sends,0);
    assert.throws(guard.assertCurrent,/DENIED/);assert.throws(guard.close,/DENIED/);assert.equal(guard.diagnostic().restored,true);
  }
});
test('concurrent, extra, reordered, rejected and pending-close requests cannot pass',async()=>{
  let resolve;const {ports}=fake(()=>new Promise(r=>resolve=r)),guard=install({ports});
  const pending=ports.global.fetch(...request(cases[0]));
  await assert.rejects(ports.global.fetch(...request(cases[1])),/DENIED/);
  assert.throws(guard.close,/DENIED/);assert.equal(guard.diagnostic().restorationAttempted,false);
  resolve({});await assert.rejects(pending,/DENIED/);assert.throws(guard.close,/DENIED/);assert.equal(guard.diagnostic().restored,true);
  for(const mode of ['extra','reorder','rejection']){
    const f=fake(mode==='rejection'?async()=>{throw Error('native failure');}:undefined),g=install({ports:f.ports});
    if(mode==='extra'){for(const row of cases)await f.ports.global.fetch(...request(row));}
    await assert.rejects(f.ports.global.fetch(...request(cases[mode==='reorder'?1:0])),/DENIED/);
    assert.throws(g.assertComplete,/DENIED/);assert.throws(g.close,/DENIED/);
  }
});
test('forbidden APIs and tampered descriptors remain sticky; foreign replacement is never overwritten',()=>{
  for(const invoke of [p=>new p.workers.Worker(),p=>new p.dns.Resolver(),p=>new p.dnsPromises.Resolver(),p=>p.dns.resolve4('example.invalid'),
    p=>p.tls.connect(),p=>p.tls.createSecureContext(),p=>p.dgram.createSocket(),p=>p.child.spawn(),p=>new p.net.Server().listen(),p=>new p.net.Socket().connect(8099,'127.0.0.1')]){
    const {ports}=fake(),g=install({ports});assert.throws(()=>invoke(ports),/DENIED/);assert.throws(g.close,/DENIED/);assert.equal(g.diagnostic().restored,true);
  }
  const {ports}=fake(),original=ports.net.Socket.prototype.connect,g=install({ports}),foreign=()=>{};
  ports.global.fetch=foreign;assert.throws(g.assertCurrent,/DENIED/);assert.throws(g.close,/DENIED/);
  assert.equal(ports.global.fetch,foreign);assert.equal(ports.net.Socket.prototype.connect,original);
  assert.equal(g.diagnostic().restored,false);assert.equal(g.diagnostic().unsafe,true);
});
