import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {installFirestoreLoopbackConnectGuard as install} from '../tools/package8-firestore-loopback-connect-guard.mjs';
function fixture(){const calls=[],prototype={connect(...args){calls.push({self:this,args});return this;}},guard=install(prototype);return{prototype,guard,calls};}
test('loopback guard delegates only canonical numeric127.0.0.1:8095 with exact receiver and callback',()=>{
  const f=fixture(),socket=Object.create(f.prototype),callback=()=>{};
  for(const args of [[{host:'127.0.0.1',port:8095},callback],[8095,'127.0.0.1',callback],[[{host:'127.0.0.1',port:8095},callback]]])assert.equal(socket.connect(...args),socket);
  assert.equal(f.calls.length,3);for(const call of f.calls){assert.equal(call.self,socket);assert.deepEqual(call.args,[{host:'127.0.0.1',port:8095},callback]);}
  assert.equal(f.guard.blocked(),0);assert.equal(Object.getOwnPropertyDescriptor(f.prototype,'connect').writable,false);
});
test('loopback guard refuses metadata remote hosts pipes wrong ports lookup overrides and getters without delegating',()=>{
  const f=fixture(),socket=Object.create(f.prototype);let reads=0;
  const getter=Object.defineProperty({port:8095},'host',{enumerable:true,get(){reads++;return '127.0.0.1';}});
  for(const args of [[{host:'169.254.169.254',port:80}],[{host:'metadata.google.internal',port:80}],['/pipe/private'],
    [{host:'localhost',port:8095}],[{host:'127.0.0.1',port:80}],[{host:'::1',port:8095}],[{host:'127.0.0.1',port:'8095'}],
    [{host:'127.0.0.1',port:8095,lookup(){}}],[{host:'127.0.0.1',port:8095,fd:3}],[getter],[[getter,null]]])
    assert.throws(()=>socket.connect(...args),{message:'FIRESTORE_NONLOOPBACK_CONNECT_DENIED'});
  assert.equal(f.calls.length,0);assert.equal(reads,0);assert.equal(f.guard.blocked(),11);
});
test('guard setup refuses malformed ports and normalizes underlying failure without argument or provider disclosure',()=>{
  for(const p of [null,{},Object.create({connect(){}})])assert.throws(()=>install(p));
  const p={connect(){throw Error('PRIVATE_REMOTE_DETAIL');}},g=install(p);
  assert.throws(()=>p.connect({host:'127.0.0.1',port:8095}),{message:'FIRESTORE_NONLOOPBACK_CONNECT_DENIED'});assert.equal(g.blocked(),1);
  let reads=0;const q={connect(){throw Object.defineProperty({},'message',{get(){reads++;throw Error('PRIVATE');}});}};install(q);
  assert.throws(()=>q.connect({host:'127.0.0.1',port:8095}),{message:'FIRESTORE_NONLOOPBACK_CONNECT_DENIED'});assert.equal(reads,0);
});
test('retained resolved metadata source has explicit none early return before discovery without SDK evaluation',()=>{
  const p='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/gcp-metadata@9.2.0/node_modules/gcp-metadata/build/src/index.js';
  const s=fs.readFileSync(p,'utf8'),a=s.indexOf('async function isAvailable()'),b=s.indexOf('await metadataAccessor(',a);
  assert.ok(a>0&&b>a);assert.match(s.slice(a,b),/case 'none':\s+return false;/);
  const matrix=fs.readFileSync('tests/security-emulator/package8-submission-activation.emulator.test.mjs','utf8');
  assert.ok(matrix.indexOf("process.env.METADATA_SERVER_DETECTION!=='none'")<matrix.indexOf("sdk('firebase-admin/app')"));
  assert.ok(matrix.indexOf('installFirestoreLoopbackConnectGuard(net.Socket.prototype)')<matrix.indexOf("sdk('firebase-admin/app')"));
});
