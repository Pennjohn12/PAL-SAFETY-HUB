import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
import {buildUploadFlowJournalSource} from '../tools/package6-upload-flow-runtime-journal-source.mjs';
import {prepareUploadFlowRuntimePlan,createUploadFlowQualificationJournal} from '../tools/package6-upload-flow-runtime-plan.mjs';
const header=JSON.stringify({version:1,scope:'P6_UPLOAD_FLOW_PLANNED_ONLY'})+'\n';
const append=JSON.stringify({version:1,kind:'PLANNED_AUDIT_WRITE'})+'\n';
function fixture(hooks={}){
  const b=buildUploadFlowJournalSource(),calls=[];
  const io={openSync:(...args)=>{calls.push(['open',...args]);return hooks.open?.(...args)??7;},
    writeSync:(fd,bytes)=>{calls.push(['write',fd,bytes.toString()]);return hooks.write?.(fd,bytes)??bytes.length;},
    fsyncSync:fd=>{calls.push(['sync',fd]);hooks.sync?.(fd);},closeSync:fd=>{calls.push(['close',fd]);hooks.close?.(fd);}};
  const make=vm.runInNewContext(b.source.replace('export function createUploadFlowJournalWriter','function createUploadFlowJournalWriter')+'\ncreateUploadFlowJournalWriter;',
    {Buffer,Object,JSON,Number,Error});
  return {b,calls,io,make:options=>make(options??{file:b.manifest.file,io})};
}
test('exact reviewed source and inert construction preserve create-new write fsync acknowledgement ordering',()=>{
  const f=fixture(),j=f.make();assert.equal(f.calls.length,0);assert.equal(j.create(header),true);assert.equal(j.append(append),true);
  assert.deepEqual(f.calls.map(r=>r[0]),['open','write','sync','write','sync']);
  assert.deepEqual(f.calls[0],['open',f.b.manifest.file,'wx',0o600]);j.close();j.close();assert.equal(f.calls.at(-1)[0],'close');
  assert.equal(j.diagnostic().executionReady,false);assert.equal(j.diagnostic().ownershipCredit,false);
  const raw=fs.readFileSync(new URL('../tests/security-emulator/package6-payroll-flow.emulator.test.mjs',import.meta.url));
  assert.throws(()=>buildUploadFlowJournalSource(()=>Buffer.concat([raw,Buffer.from('\n')])));
  assert.throws(()=>f.make({file:f.b.manifest.file.replace('r01','r02'),io:f.io}));
});
test('actual upload planning journal composes without recording capability or private payload',()=>{
  class Timestamp{constructor(seconds,nanoseconds){Object.assign(this,{seconds,nanoseconds});}static fromDate(d){const ms=d.getTime(),s=Math.floor(ms/1000);return new Timestamp(s,(ms-s*1000)*1000000);}}
  const plan=prepareUploadFlowRuntimePlan({owner:'p6upload-'+'b'.repeat(32),nowMillis:1000,Timestamp});
  const f=fixture(),writer=f.make(),journal=createUploadFlowQualificationJournal(plan,{create:writer.create,append:writer.append});
  assert.equal(journal.reserveAuditWrite('sensitiveVaultAuditEvents/12345678-1234-1234-1234-123456789abc'),true);
  assert.equal(f.calls.filter(r=>r[0]==='sync').length,2);
  const persisted=f.calls.filter(r=>r[0]==='write').map(r=>r[2]).join('');
  for(const secret of [plan.request.token,plan.request.grantToken,plan.request.notes])assert.equal(persisted.includes(secret),false);
  writer.close();assert.equal(plan.cleanupReady,false);
});
test('partial writes and sync/open failures poison the instance with no retry or admission success',()=>{
  for(const hooks of [{write:()=>1},{sync:()=>{throw Error('private fsync');}},{open:()=>{throw Error('private existing');}}]){
    const f=fixture(hooks),j=f.make();assert.throws(()=>j.create(header),/^Error: P6_UPLOAD_JOURNAL_DENIED$/);
    const n=f.calls.length;assert.throws(()=>j.create(header));assert.throws(()=>j.append(append));assert.equal(f.calls.length,n);
    assert.equal(j.diagnostic().unsafe,true);j.close();
  }
});
test('reentrant open write and sync callbacks cannot obtain an acknowledgement or close an active descriptor',()=>{
  for(const stage of ['open','write','sync']){
    let j;const f=fixture({[stage]:()=>{assert.throws(()=>j.close());return stage==='open'?7:stage==='write'?header.length:undefined;}});j=f.make();
    assert.throws(()=>j.create(header));assert.equal(j.diagnostic().unsafe,true);assert.equal(f.calls.some(r=>r[0]==='close'),false);
    j.close();assert.equal(f.calls.at(-1)[0],'close');
  }
});
test('format caps closed state and duplicate create fail before another IO operation',()=>{
  for(const line of ['bad\n','{}\n',header+'\n',header.replace('\n','\r\n'),JSON.stringify({version:1,scope:'P6_UPLOAD_FLOW_PLANNED_ONLY',extra:'x'.repeat(16384)})+'\n']){
    const f=fixture(),j=f.make();assert.throws(()=>j.create(line));assert.equal(f.calls.length,0);j.close();
  }
  const f=fixture(),j=f.make();j.create(header);assert.throws(()=>j.create(header));j.close();assert.throws(()=>j.append(append));
  const g=fixture(),k=g.make();k.create(header);for(let i=0;i<7;i++)k.append(append);const n=g.calls.length;
  assert.throws(()=>k.append(append));assert.equal(g.calls.length,n);k.close();
});
test('primary journal failure and descriptor closure failure remain separately observable fixed errors',()=>{
  const f=fixture({write:()=>{throw Error('PRIVATE write');},close:()=>{throw Error('PRIVATE close');}}),j=f.make();
  let primary,closure;try{j.create(header);}catch(e){primary=e;}try{j.close();}catch(e){closure=e;}
  assert.equal(primary.message,'P6_UPLOAD_JOURNAL_DENIED');assert.equal(closure.message,'P6_UPLOAD_JOURNAL_DENIED');
  assert.notEqual(primary,closure);assert.equal(j.diagnostic().closed,true);assert.equal(j.diagnostic().unsafe,true);
});

test('invalid returned descriptor never acquires close authority or admits a write',()=>{
  for(const invalid of [-1,1.5,'7',undefined]){
    const f=fixture();f.io.openSync=()=>invalid;const j=f.make();
    assert.throws(()=>j.create(header));j.close();assert.equal(f.calls.length,0);assert.equal(j.diagnostic().unsafe,true);
  }
});
