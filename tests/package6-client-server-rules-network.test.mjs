// Injected containment tests. No real socket, process, DNS, SDK or emulator use.
import test from 'node:test';
import assert from 'node:assert/strict';
import {permittedMatrixSocket,permittedMatrixUrl,installSameVersionNetworkGuard} from '../tools/package6-client-server-rules-network.mjs';
function model(){
  const calls=[];const fn=name=>function(...args){calls.push([name,args]);return name;};
  const net={Socket:class{},Server:class{}};net.Socket.prototype.connect=fn('socket');net.Server.prototype.listen=fn('listen');
  const dns={Resolver:fn('resolver'),lookup:fn('lookup'),resolve4:fn('resolve4'),reverse:fn('reverse'),setServers:fn('setServers'),
    promises:{Resolver:fn('promiseResolver'),lookup:fn('promiseLookup'),resolve4:fn('promiseResolve')}};
  const child=Object.fromEntries(['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork'].map(n=>[n,fn(n)]));
  return {calls,net,dns,child,tls:{connect:fn('tls'),createSecureContext:fn('context')},dgram:{createSocket:fn('udp')},
    workers:{Worker:fn('worker')},global:{fetch:fn('fetch')},sync:fn('sync')};
}
test('matrix socket and URL policy admits only its two literal loopback endpoints',()=>{
  for(const args of [[8097,'127.0.0.1'],[{host:'127.0.0.1',port:9201}],[[{host:'127.0.0.1',port:'8097'}]]])assert.equal(permittedMatrixSocket(args),true);
  for(const args of [[443,'example.invalid'],[8097,'localhost'],[{host:'127.0.0.1',port:8098}],[{host:'127.0.0.1',port:8097,path:'x'}],[{host:'127.0.0.1',port:8097,fd:4}],[8097]])assert.equal(permittedMatrixSocket(args),false);
  for(const url of ['http://127.0.0.1:8097/a','http://127.0.0.1:9201/a'])assert.equal(permittedMatrixUrl(url),true);
  for(const url of ['https://127.0.0.1:9201','http://example.invalid:8097','http://u:p@127.0.0.1:8097','http://127.0.0.1:9151'])assert.equal(permittedMatrixUrl(url),false);
});
test('injected hooks block outside operations and restore every original descriptor',async()=>{
  const p=model(),socket=p.net.Socket.prototype.connect,spawn=p.child.spawn,fetch=p.global.fetch,guard=installSameVersionNetworkGuard(p);
  assert.equal(new p.net.Socket().connect({host:'127.0.0.1',port:8097}),'socket');
  assert.equal(p.global.fetch('http://127.0.0.1:9201/x',{redirect:'follow'}),'fetch');
  assert.equal(p.calls.find(([n])=>n==='fetch')[1][1].redirect,'error');
  for(const invoke of [()=>new p.net.Socket().connect(443,'example.invalid'),()=>new p.net.Server().listen(9201),()=>p.child.spawn('x'),
    ()=>p.tls.connect(),()=>p.dgram.createSocket(),()=>new p.workers.Worker(),()=>new p.dns.Resolver(),()=>new p.dns.promises.Resolver(),()=>p.dns.resolve4('example.invalid'),()=>p.global.fetch('https://example.invalid')])assert.throws(invoke,/NETWORK_DENIED/);
  assert.equal(guard.blocked(),10);
  assert.deepEqual(await p.dns.promises.lookup('127.0.0.1',{all:true}),[{address:'127.0.0.1',family:4}]);
  await new Promise((resolve,reject)=>p.dns.lookup('127.0.0.1',{},(error,address,family)=>{try{assert.equal(error,null);assert.equal(address,'127.0.0.1');assert.equal(family,4);resolve();}catch(e){reject(e);}}));
  guard.close();guard.close();assert.equal(p.net.Socket.prototype.connect,socket);assert.equal(p.child.spawn,spawn);assert.equal(p.global.fetch,fetch);
});
test('partial hook installation or modified hooks restore safely and cannot report success',()=>{
  const p=model(),original=p.net.Socket.prototype.connect;delete p.child.fork;
  assert.throws(()=>installSameVersionNetworkGuard(p),/HOOK_SHAPE/);assert.equal(p.net.Socket.prototype.connect,original);
  const q=model(),saved=q.child.spawn,guard=installSameVersionNetworkGuard(q);q.child.spawn=()=>{};
  assert.throws(()=>guard.close(),/HOOK_CHANGED/);assert.equal(q.child.spawn,saved);
});
