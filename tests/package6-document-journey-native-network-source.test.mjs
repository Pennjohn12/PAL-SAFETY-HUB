// Generated guard against pinned injected-network fixture only. No real sockets.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {EventEmitter} from 'node:events';
import {prepareDocumentJourneyNativeNetworkSource} from '../tools/package6-document-journey-native-network-source.mjs';
const sha=value=>createHash('sha256').update(value).digest('hex');
const prepared=prepareDocumentJourneyNativeNetworkSource({startedAtMs:1800000000000});
const install=new Function('types',prepared.source.replace("import {types} from 'node:util';",'').replace('export function installDocumentJourneyNativeNetworkGuard','function installDocumentJourneyNativeNetworkGuard')+'\nreturn installDocumentJourneyNativeNetworkGuard;')(types);
const prior=fs.readFileSync(new URL('./package6-document-intake-runtime-network-source.test.mjs',import.meta.url),'utf8');
assert.equal(sha(prior),'1d2aad892eeb2e9fe742d129047df7703c15de799916ce017553c99b5965e4b4');
const begin=prior.indexOf('function fixture(){'),end=prior.indexOf('\ntest(',begin);assert.ok(begin>0&&end>begin);
// Reuse fixture construction, never register or replay the old HTTP tests.
const fixture=new Function('EventEmitter','assert','install',prior.slice(begin,end)+'\nreturn fixture;')(EventEmitter,assert,install);
test('source pins, direct-host surface and separate operation ceiling remain explicit',()=>{
  assert.throws(()=>prepareDocumentJourneyNativeNetworkSource({startedAtMs:1800000000000},()=>Buffer.from('drift')));
  assert.throws(()=>prepareDocumentJourneyNativeNetworkSource({startedAtMs:1800000000000},undefined,()=>({source:'drift',manifest:{sourceSha256:'drift'}})));
  assert.equal(prepared.manifest.maxConnectionAttempts,327);assert.equal(prepared.manifest.actorCallOptionCeiling,7);assert.equal(prepared.manifest.canonicalCallOptionCeiling,320);
  assert.equal(prepared.manifest.listeners,0);assert.equal(prepared.manifest.httpCreateServerPort,false);assert.equal(prepared.manifest.executionReady,false);
  assert.doesNotMatch(prepared.source,/nativeCreateServer|function createServer|listenerStarted|const expected=/);
});
test('exact loopback Firestore socket requires observed close and no HTTP listener lifecycle',async()=>{
  const f=fixture();assert.equal(Object.hasOwn(f.guard,'createServer'),false);
  const socket=new f.ports.net.Socket();socket.connect({host:'127.0.0.1',port:8095});assert.equal(f.counts().connects,1);assert.equal(f.counts().listens,0);assert.equal(f.guard.diagnostic().openSockets,1);
  assert.deepEqual(await f.ports.dnsPromises.lookup('127.0.0.1'),{address:'127.0.0.1',family:4});
  const literal=await new Promise((resolve,reject)=>f.ports.dns.lookup('127.0.0.1',{all:true},(error,result)=>error?reject(error):resolve(result)));assert.deepEqual(literal,[{address:'127.0.0.1',family:4}]);
  socket.emit('close');assert.equal(f.guard.assertComplete(),true);f.guard.close();assert.equal(f.guard.diagnostic().restored,true);assert.equal(f.guard.diagnostic().listeners,0);assert.equal(f.guard.diagnostic().transportShutdownProven,false);
});
test('all listeners, external network, TLS, DNS discovery, fetch, processes and workers are blocked',async()=>{
  const actions=[f=>new f.ports.net.Server().listen({host:'127.0.0.1',port:8095}),f=>new f.ports.net.Server().listen({host:'127.0.0.1',port:8099,exclusive:true}),
    f=>new f.ports.net.Socket().connect({host:'127.0.0.1',port:443}),f=>new f.ports.net.Socket().connect({host:'localhost',port:8095}),f=>new f.ports.net.Socket().connect({host:'127.0.0.1',port:8095,path:'pipe'}),
    f=>f.ports.tls.connect(),f=>f.ports.tls.createSecureContext(),f=>f.ports.dgram.createSocket(),f=>f.ports.child.spawn(),f=>new f.ports.workers.Worker(),
    f=>f.ports.global.fetch('http://127.0.0.1:8095'),f=>f.ports.dns.resolve4('example.invalid'),f=>new f.ports.dns.Resolver().resolve4('example.invalid'),f=>f.ports.dnsPromises.lookup('example.invalid')];
  for(const action of actions){const f=fixture();await assert.rejects(async()=>action(f),/DENIED/);assert.equal(f.counts().connects,0);assert.equal(f.counts().listens,0);assert.throws(f.guard.close,/DENIED/);assert.equal(f.guard.diagnostic().restored,true);}
});
test('open sockets prevent restoration; close evidence cannot authorize reuse or remove poison',()=>{
  const f=fixture(),socket=new f.ports.net.Socket();socket.connect(8095,'127.0.0.1');assert.throws(f.guard.close,/DENIED/);assert.equal(f.guard.diagnostic().restorationAttempted,false);
  socket.emit('close');assert.throws(f.guard.close,/DENIED/);assert.equal(f.guard.diagnostic().restored,true);
  const g=fixture(),s=new g.ports.net.Socket();s.connect(8095,'127.0.0.1');s.emit('close');assert.throws(()=>s.connect(8095,'127.0.0.1'),/DENIED/);assert.equal(g.counts().connects,1);assert.throws(g.guard.close,/DENIED/);
});
test('327 total connections ceiling is finite; drift cannot overwrite foreign methods during restore',()=>{
  const f=fixture();for(let i=0;i<327;i++){const s=new f.ports.net.Socket();s.connect(8095,'127.0.0.1');s.emit('close');}
  assert.equal(f.guard.assertComplete(),true);assert.throws(()=>new f.ports.net.Socket().connect(8095,'127.0.0.1'),/DENIED/);assert.equal(f.counts().connects,327);assert.throws(f.guard.close,/DENIED/);
  const g=fixture(),foreign=()=>{};g.ports.global.fetch=foreign;assert.throws(g.guard.assertCurrent,/DENIED/);assert.throws(g.guard.close,/DENIED/);assert.equal(g.ports.global.fetch,foreign);assert.equal(g.guard.diagnostic().restored,false);
});
