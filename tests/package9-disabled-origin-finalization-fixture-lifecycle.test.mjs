import test from 'node:test';
import assert from 'node:assert/strict';
import {runOwnedFinalizationFixture} from './security-emulator/package9-disabled-origin-finalization-fixture-lifecycle.mjs';

test('setup failure after registration never attempts unsafe cleanup',async()=>{
  let cleanupCalls=0;
  await assert.rejects(runOwnedFinalizationFixture({
    setup:async register=>{
      register({safety:{cleanup:async()=>{cleanupCalls++;}}});
      throw Error('Q injected setup failure');
    },body:async()=>assert.fail('body must not run')
  }),/injected setup failure/);
  assert.equal(cleanupCalls,0);
});

test('lost timeout uncertainty is recovered by draining every tracked operation',async()=>{
  let cleanupCalls=0,release;
  const delayed=new Promise(resolve=>{release=resolve;});
  const pending=runOwnedFinalizationFixture({drainMs:10,
    setup:async register=>{
      const fixture={safety:{cleanup:async()=>{cleanupCalls++;}}};register(fixture);return fixture;
    },body:async(_fixture,track)=>{
      // The outer assertion deliberately replaces the timeout with AssertionError.
      await assert.rejects(Promise.race([
        track(delayed),new Promise((_,reject)=>setTimeout(()=>{
          const error=Error('Q injected timeout');error.uncertain=true;reject(error);
        },1))]),/different expected message/);
    }});
  await assert.rejects(pending,error=>error?.uncertain===true);
  assert.equal(cleanupCalls,0);
  release();
});

test('settled tracked operations permit exact cleanup',async()=>{
  let cleanupCalls=0;
  const result=await runOwnedFinalizationFixture({
    setup:async register=>{
      const fixture={safety:{cleanup:async()=>{cleanupCalls++;}}};register(fixture);return fixture;
    },body:async(_fixture,track)=>(await track(Promise.resolve('ok')))
  });
  assert.equal(result,'ok');assert.equal(cleanupCalls,1);
});
