import test from 'node:test';
import assert from 'node:assert/strict';
import {classifyLoopbackEvidence} from '../tools/package8-loopback-result-contract.mjs';
import {SHA,evidence} from './helpers/loopback-evidence-fixture.mjs';
const denied=v=>{const r=classifyLoopbackEvidence(v,SHA);assert.equal(r.status,'NATIVE_DOM_EVIDENCE_REJECTED');assert.equal(r.releaseReady,false);};
test('exact synthetic evidence shape is accepted only as shape, never release or authenticity proof',()=>{
  const r=classifyLoopbackEvidence(evidence(),SHA);assert.equal(r.status,'NATIVE_DOM_EVIDENCE_SHAPE_ACCEPTED');assert.equal(r.releaseReady,false);
  assert.match(r.scope,/NO_SDK_NO_HTTP_JWT_RULES_PROVIDER_ACCEPTANCE/);
});
test('unrun partial duplicate reordered extra and old SDK case labels cannot pass',()=>{
  for(const mutate of [e=>{e.page.status='UNRUN';},e=>{e.page.text='P8_NATIVE_BROWSER_UI_PASS|SDK_IMPORT_ONLY';},
    e=>{e.page.stages.pop();},e=>{e.page.stages.push('extra');},e=>{e.page.stages.reverse();},
    e=>{e.page.stages[0]=e.page.stages[1];},e=>{e.page.finished=false;},e=>{e.page.failed=true;}]){const e=evidence();mutate(e);denied(e);}
});
test('wrong artifact origin host timing network CSP counts and unverified shutdown fail fixed',()=>{
  for(const mutate of [e=>{e.artifactSha256='b'.repeat(64);},e=>{e.origin=e.origin.replace('127.0.0.1','localhost');},
    e=>{e.elapsedMs=60001;},e=>{e.elapsedMs=NaN;},e=>{e.page.networkAttempts=1;},e=>{e.page.violations=1;},
    e=>{e.server.claimCount=2;},e=>{e.server.servedCount=0;},e=>{e.server.unexpectedRequestCount=1;},
    e=>{e.server.host='0.0.0.0';},e=>{e.server.port=41938;},e=>{e.server.family='IPv6';},e=>{e.server.shutdownVerified=false;}]){
    const e=evidence();mutate(e);denied(e);}
});
test('accessors extra fields symbols sparse stages and reflective exceptions cannot leak or fabricate acceptance',()=>{
  for(const kind of ['accessor','extra','symbol','sparse','proxy']){
    let calls=0,e=evidence();if(kind==='accessor')Object.defineProperty(e.page,'status',{enumerable:true,get(){calls++;throw Error('PRIVATE');}});
    if(kind==='extra')e.page.privatePayload='PRIVATE';if(kind==='symbol')e[Symbol('extra')]=true;
    if(kind==='sparse')delete e.page.stages[0];if(kind==='proxy')e=new Proxy(e,{ownKeys(){throw Error('PRIVATE');}});
    denied(e);assert.equal(calls,0);assert(!JSON.stringify(classifyLoopbackEvidence(e,SHA)).includes('PRIVATE'));
  }
});
