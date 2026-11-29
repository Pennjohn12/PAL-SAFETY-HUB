import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createDocumentJourneyActorIo,ACTOR_JOURNAL_FILE} from '../tools/package6-document-journey-actor-io.mjs';
function fixture(change={}){
 let bytes=Buffer.alloc(0),opens=0,writes=0,syncs=0,closes=0,reads=0,stats=0,ino=55,link=false,io;
 const stat=()=>({dev:1,ino,size:bytes.length,isFile:()=>true,isSymbolicLink:()=>link});
 const native={openSync(name,flags,mode){assert.equal(name,ACTOR_JOURNAL_FILE);assert.equal(flags,'wx');assert.equal(mode,0o600);opens++;change.open?.();return 7;},
  writeSync(fd,buffer){assert.equal(fd,7);writes++;if(change.write)return change.write(buffer,io);bytes=Buffer.concat([bytes,buffer]);return buffer.length;},
  fsyncSync(fd){assert.equal(fd,7);syncs++;change.sync?.(io);},fstatSync(fd){assert.equal(fd,7);return stat();},closeSync(fd){assert.equal(fd,7);closes++;change.close?.();},
  lstatSync(path){assert.equal(path,ACTOR_JOURNAL_FILE);stats++;change.stat?.(stats,()=>ino++,()=>link=true);return stat();},readFileSync(path){assert.equal(path,ACTOR_JOURNAL_FILE);reads++;return change.read?.(bytes)??Buffer.from(bytes);}};
 io=createDocumentJourneyActorIo(native);
 return {io,native,stats:()=>({opens,writes,syncs,closes,reads,stats}),fill(){io.writer.create('{"a":1}\n');io.writer.append('{"b":2}\n');io.writer.append('{"c":3}\n');},bytes:()=>Buffer.from(bytes)};
}
test('descriptor-owned create-new three-line actor journal fsyncs each record and verifies same inode/content after close',()=>{
 const f=fixture();f.fill();f.io.writer.close();const result=f.io.verifyClosed();assert.equal(result.lines,3);assert.equal(result.sha256,createHash('sha256').update(f.bytes()).digest('hex'));assert.equal(result.nativeQualified,false);assert.equal(result.durabilityQualified,false);assert.deepEqual(f.stats(),{opens:1,writes:3,syncs:3,closes:1,reads:1,stats:2});
});
test('short/uncertain writes and flush failure never retry or earn readback',()=>{
 for(const change of [{write:buffer=>buffer.length-1},{sync(){throw Error('uncertain fsync');}},{write(buffer){buffer[0]^=1;return buffer.length;}}]){
  const f=fixture(change);assert.throws(()=>f.io.writer.create('{}\n'));assert.equal(f.stats().writes,1);assert.throws(()=>f.io.writer.append('{}\n'));assert.throws(()=>f.io.writer.close());assert.equal(f.stats().closes,1);assert.throws(()=>f.io.verifyClosed());
 }
});
test('replacement inode/symlink or changed bytes cannot pass verification',()=>{
 for(const change of [{stat(n,replace){if(n===1)replace();}},{stat(n,replace,link){if(n===1)link();}},{stat(n,replace){if(n===2)replace();}},{read:bytes=>Buffer.from(bytes.toString().replace('1','9'))}]){
  const f=fixture(change);f.fill();f.io.writer.close();assert.throws(()=>f.io.verifyClosed());assert.equal(f.io.diagnostic().unsafe,true);
 }
});
test('drifted IO uses captured close only and never replacement close or read methods',()=>{
 const f=fixture();f.fill();let invoked=0;f.native.closeSync=()=>{invoked++;};assert.throws(()=>f.io.writer.close());assert.equal(invoked,0);assert.equal(f.stats().closes,1);assert.throws(()=>f.io.verifyClosed());assert.equal(f.stats().reads,0);
});
test('callback reentry cannot append or close under an active write',()=>{
 let inner;const f=fixture({write(buffer,io){assert.throws(()=>io.writer.close());inner=io.diagnostic();return buffer.length;}});assert.throws(()=>f.io.writer.create('{}\n'));assert.equal(inner.busy,true);assert.equal(f.stats().closes,0);assert.throws(()=>f.io.writer.close());assert.equal(f.stats().closes,1);
});
test('line/open bounds and incomplete journals fail closed without writes outside exact file',()=>{
 const f=fixture();assert.throws(()=>f.io.writer.append('{}\n'));assert.equal(f.stats().opens,0);
 const g=fixture();assert.throws(()=>g.io.writer.create('{}\n{}\n'));assert.equal(g.stats().opens,0);
 const h=fixture();h.io.writer.create('{}\n');h.io.writer.close();assert.throws(()=>h.io.verifyClosed());assert.equal(h.stats().reads,0);
 const j=fixture();j.fill();assert.throws(()=>j.io.writer.append('{}\n'));assert.equal(j.stats().writes,3);
});
test('reader never invokes filesystem getter/proxy ports',()=>{
 let seen=0;assert.throws(()=>createDocumentJourneyActorIo({get openSync(){seen++;}}));assert.throws(()=>createDocumentJourneyActorIo(new Proxy({},{getOwnPropertyDescriptor(){seen++;throw Error('trap');}})));assert.equal(seen,0);
});
