import test from 'node:test';
import assert from 'node:assert/strict';
import {classifyLoopbackCapture} from '../tools/package8-loopback-capture-contract.mjs';
import {SHA,evidence} from './helpers/loopback-evidence-fixture.mjs';
const capture=()=>{const e=evidence();return {artifactSha256:SHA,elapsedMs:e.elapsedMs,pageText:JSON.stringify(e.page),server:e.server};};
const reject=v=>{const r=classifyLoopbackCapture(v,SHA);assert.equal(r.status,'NATIVE_DOM_CAPTURE_REJECTED');assert.equal(r.releaseReady,false);
  assert.ok(!JSON.stringify(r).includes('PRIVATE'));};
test('fixed canonical visible JSON composes exact classifier without claiming authenticity or release',()=>{
  const r=classifyLoopbackCapture(capture(),SHA);assert.equal(r.status,'NATIVE_DOM_CAPTURE_SHAPE_ACCEPTED');
  assert.equal(r.releaseReady,false);assert.equal(r.authenticityVerified,false);
});
test('duplicate keys whitespace wrapped malformed oversized and private text refuse, not repaired',()=>{
  const c=capture();for(const pageText of ['',c.pageText+' ',c.pageText.replace('{','{"status":"FAIL",'),'<pre>'+c.pageText+'</pre>',
    '{','PRIVATE','x'.repeat(8193)])reject({...c,pageText});
});
test('stale artifact unrun stage network failure absent shutdown and untrusted property shapes refuse',()=>{
  for(const mutate of [c=>{c.artifactSha256='b'.repeat(64);},c=>{c.elapsedMs=60001;},c=>{c.server.shutdownVerified=false;},
    c=>{const p=JSON.parse(c.pageText);p.stages.pop();c.pageText=JSON.stringify(p);},
    c=>{const p=JSON.parse(c.pageText);p.networkAttempts=1;c.pageText=JSON.stringify(p);},c=>{c.extra=true;}]){
    const c=capture();mutate(c);reject(c);}
  const c=capture();let reads=0;Object.defineProperty(c,'pageText',{enumerable:true,get(){reads++;throw Error('PRIVATE');}});
  reject(c);assert.equal(reads,0);reject(new Proxy(capture(),{ownKeys(){throw Error('PRIVATE');}}));
});
