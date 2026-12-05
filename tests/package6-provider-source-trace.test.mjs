import test from 'node:test';
import assert from 'node:assert/strict';
import {createProviderSourceTrace} from '../tools/package6-provider-source-trace.mjs';
const totals={entries:9725,directories:1708,files:3112,links:754,sourceBytes:30810774};
function fixture(){let stamp=0;const lines=[];return {lines,clock:value=>stamp=value,trace:createProviderSourceTrace({now:()=>stamp,write:line=>lines.push(line)})};}
test('source trace distinguishes useful inventory completion summary and natural process exit without private paths',()=>{
  const f=fixture();f.trace.record('START');f.trace.record('INPUTS_VERIFIED');f.trace.record('BUNDLE_BUILT');
  f.clock(50000);f.trace.record('INVENTORY_PROGRESS',{...totals,entries:5000});f.clock(89252);f.trace.record('INVENTORY_COMPLETE',totals);
  f.trace.record('MANIFEST_PERSISTED');f.clock(89260);f.trace.record('SUMMARY_QUEUED',{activeResources:2});
  f.trace.record('SUMMARY_FLUSHED',{activeResources:0});
  f.clock(89270);f.trace.record('BEFORE_EXIT',{activeResources:0});f.trace.record('EXIT',{code:0});
  const rows=f.lines.map(line=>JSON.parse(line));assert.equal(rows.at(-1).stage,'EXIT');assert.equal(rows.at(-1).elapsedMs,89270);
  assert.equal(rows[3].entries,5000);assert.doesNotMatch(f.lines.join(''),/Users|credential|token|nonce|synthetic\.pdf/);
  assert.throws(()=>f.trace.record('EXIT',{code:0}));
});
test('trace rejects backwards clocks unexpected fields getters stage rewinds and missing fields without emitting data',()=>{
  for(const mutate of [f=>f.trace.record('START',{private:'SECRET'}),f=>f.trace.record('INVENTORY_PROGRESS',{}),
    f=>{f.clock(-1);f.trace.record('INPUTS_VERIFIED');},f=>f.trace.record('not-a-stage')]){
    const f=fixture();f.trace.record('START');assert.throws(()=>mutate(f),/TRACE_DENIED/);assert.equal(f.lines.length,1);
  }
  const f=fixture();f.trace.record('START');f.trace.record('BUNDLE_BUILT');assert.throws(()=>f.trace.record('INPUTS_VERIFIED'));
  let touched=0;const d={};Object.defineProperty(d,'activeResources',{enumerable:true,get(){touched++;throw Error('PRIVATE');}});
  assert.throws(()=>f.trace.record('SUMMARY_QUEUED',d));assert.equal(touched,0);
});
test('trace has fixed event and byte caps and preserves sink failure rather than manufacturing an exit record',()=>{
  const f=fixture();f.trace.record('START');for(let i=1;i<128;i++)f.trace.record('INVENTORY_PROGRESS',totals);
  assert.throws(()=>f.trace.record('INVENTORY_PROGRESS',totals));assert.ok(f.lines.join('').length<65536);
  assert.throws(()=>createProviderSourceTrace({now:()=>0,write(){throw Error('synthetic sink failure');}}).record('START'),/sink failure/);
  const g=fixture();g.trace.record('START');g.trace.record('FAILED');assert.throws(()=>g.trace.record('SUMMARY_QUEUED',{activeResources:0}));
  g.trace.record('EXIT',{code:1});assert.equal(JSON.parse(g.lines.at(-1)).code,1);
});
