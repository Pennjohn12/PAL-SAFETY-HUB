// New seed/journal integration boundaries only; all ports are injected memory.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {types} from 'node:util';
import {buildDocumentIntakeRuntimeBindingSource} from '../tools/package6-document-intake-runtime-binding-source.mjs';
import {createDocumentIntakeRuntimeJournal} from '../tools/package6-document-intake-runtime-journal.mjs';
import {createDocumentServerClientIntakeFixture} from '../tools/package6-document-server-client-intake-fixture.mjs';
import {withPayrollWitness} from './security-emulator/package6-payroll-commit-witness.mjs';
const built=buildDocumentIntakeRuntimeBindingSource();
const createWriter=new Function(built.writerSource.replace(/^export /gm,'')+';return createDocumentIntakeJournalWriter;')();
const createBinding=new Function('types','withPayrollWitness',built.bindingSource.replace(/^import .*;\n/gm,'').replace(/^export /gm,'')+';return createDocumentIntakeOperationBinding;')(types,withPayrollWitness);
function fixture({failSyncAt=0,shortAt=0,closeFails=false,afterSync=()=>{}}={}){
  const manifest=createDocumentServerClientIntakeFixture({startedAtMs:Date.now()}).manifest,lines=[],events=[];
  let syncs=0,writeCalls=0,closes=0;
  const writer=createWriter({file:built.manifest.file,io:{openSync(file,flag,mode){assert.equal(file,built.manifest.file);assert.equal(flag,'wx');assert.equal(mode,0o600);return 11;},
    writeSync(fd,value){assert.equal(fd,11);writeCalls++;lines.push(value.toString());events.push('write');return writeCalls===shortAt?value.length-1:value.length;},
    fsyncSync(fd){assert.equal(fd,11);events.push('fsync');if(++syncs===failSyncAt)throw Error('fake-sync-error');afterSync(syncs);},
    closeSync(fd){assert.equal(fd,11);closes++;if(closeFails)throw Error('fake-close-error');}}});
  const journal=createDocumentIntakeRuntimeJournal({startedAtMs:manifest.startedAtMs,writer});
  let seeded=false,unsafe=false,ledgerPending=null,operation=0,receipt=null,state={phase:'IDLE',unsafe:false},currentPaths;
  const ledger={begin(input){assert.equal(input.kind,seeded?'JOURNEY':'INTAKE_SEED');currentPaths=input.writes.map(r=>r.path);
      assert.deepEqual(currentPaths,seeded?[manifest.applicationWritePath]:manifest.seedPaths);events.push('admit');ledgerPending={};return ledgerPending;},
    async observe(token,r){assert.equal(token,ledgerPending);assert.equal(r,receipt);events.push('bind');seeded=true;ledgerPending=null;},
    fail(){unsafe=true;throw Error('fake-ledger-terminal');},
    diagnostic:()=>({seeded,unsafe,closed:false,busy:false,pending:ledgerPending?1:0})};
  const binding=createBinding({ledger,journal});
  const witness={begin(){state={phase:'IDLE',unsafe:false};receipt=null;},take(){return receipt;},cancel(){},diagnostic:()=>state};
  binding.attachWitness(witness);
  async function run({lost=false,badReceipt=false}={}){
    const paths=seeded?[manifest.applicationWritePath]:manifest.seedPaths;
    const writes=paths.map(path=>({path,kind:seeded?'update':'create',value:{model:true},merge:false}));
    return binding.run({kind:seeded?'JOURNEY':'INTAKE_SEED',writes,action:async()=>{
      const token=binding.journalPorts.before({kind:'JOURNEY_WRITE',paths,requestSha256:'a'.repeat(64)});
      assert.equal(events.at(-1),'fsync');events.push('fake-rpc');if(lost)throw Error('fake-lost-ack');
      binding.journalPorts.after(token,'b'.repeat(64));
      receipt={commitTime:{},writes:paths.map(path=>({path:badReceipt?'newHireIntakes/wrong':path,updateTime:{},transforms:[]}))};
      state={phase:'RETURNED',unsafe:false,sent:true,resolved:true,association:{scope:++operation,request:operation,requestWrites:paths.length,transaction:false}};
      return 'original-action-result';
    }});
  }
  return {manifest,journal,writer,binding,run,lines,events,closes:()=>closes,unsafe:()=>unsafe};
}
test('seed and one-update adaptation retain the original controller and durable writer pins',()=>{
  assert.equal(built.manifest.maxCommits,2);assert.equal(built.manifest.maxWrites,4);
  for(const k of ['executionReady','nativeQualified','durabilityQualified','ownershipCredit','cleanupReady'])assert.equal(built.manifest[k],false);
  for(const input of Object.keys(built.manifest.inputs))assert.throws(()=>buildDocumentIntakeRuntimeBindingSource(name=>name===input?Buffer.from('drift'):fs.readFileSync(new URL('../'+name,import.meta.url))));
});
test('one pre-seed witness and one update each persist before dispatch and associate before binding',async()=>{
  const f=fixture();assert.equal(await f.run(),'original-action-result');assert.equal(await f.run(),'original-action-result');
  assert.deepEqual(f.lines.map(line=>JSON.parse(line).kind??'HEADER'),['HEADER','PLANNED_INTAKE_COMMIT','OBSERVED_INTAKE_COMMIT','PLANNED_INTAKE_COMMIT','OBSERVED_INTAKE_COMMIT']);
  assert.equal(f.events.filter(x=>x==='fake-rpc').length,2);assert.equal(f.binding.diagnostic().completed,2);assert.equal(f.journal.diagnostic().completed,2);
  assert.equal(f.lines.join('').includes('synthetic-client-server-capability'),false);
  f.binding.close();f.journal.close();f.journal.close();assert.equal(f.closes(),1);
});
test('short write or fsync failure blocks dispatch and never automatically retries',async()=>{
  for(const options of [{shortAt:2},{failSyncAt:2}]){
    const f=fixture(options);await assert.rejects(f.run());assert.equal(f.events.includes('fake-rpc'),false);
    const count=f.lines.length;await assert.rejects(f.run());assert.equal(f.lines.length,count);
    assert.throws(()=>f.journal.close());assert.equal(f.closes(),1);assert.equal(f.unsafe(),true);
  }
});
test('lost acknowledgement and wrong receipt preserve uncertainty without another write or cleanup',async()=>{
  for(const options of [{lost:true},{badReceipt:true}]){
    const f=fixture();await assert.rejects(f.run(options));assert.equal(f.unsafe(),true);assert.equal(f.binding.diagnostic().completed,0);
    const calls=f.events.filter(x=>x==='fake-rpc').length;await assert.rejects(f.run());assert.equal(f.events.filter(x=>x==='fake-rpc').length,calls);
    try{f.journal.close();}catch{}assert.equal(f.closes(),1);assert.equal(f.binding.diagnostic().cleanupReady,false);
  }
});
test('unexpected paths duplicate response and reentry cannot add journal authority',async()=>{
  const f=fixture();assert.throws(()=>f.journal.before({kind:'JOURNEY_WRITE',paths:['newHireIntakes/other'],requestSha256:'a'.repeat(64)}));
  assert.equal(f.lines.length,1);assert.throws(()=>f.journal.close());assert.equal(f.closes(),1);
  const g=fixture(),row={kind:'JOURNEY_WRITE',paths:g.manifest.seedPaths,requestSha256:'a'.repeat(64)},t=g.journal.before(row);
  g.journal.after(t,'b'.repeat(64));assert.throws(()=>g.journal.after(t,'b'.repeat(64)));assert.equal(g.lines.length,3);
  const h=fixture();const value={kind:'JOURNEY_WRITE',paths:h.manifest.seedPaths};let getter=0;
  Object.defineProperty(value,'requestSha256',{enumerable:true,get(){getter++;return 'a'.repeat(64);}});
  assert.throws(()=>h.journal.before(value));assert.equal(getter,0);assert.equal(h.lines.length,1);
  assert.equal(h.journal.diagnostic().unsafe,true);
  assert.throws(()=>h.journal.before({kind:'JOURNEY_WRITE',paths:h.manifest.seedPaths,requestSha256:'a'.repeat(64)}));assert.equal(h.lines.length,1);
  let q;q=fixture({afterSync:n=>{if(n===2)try{q.journal.before({kind:'JOURNEY_WRITE',paths:q.manifest.seedPaths,requestSha256:'a'.repeat(64)});}catch{}}});
  await assert.rejects(q.run());assert.equal(q.events.includes('fake-rpc'),false);assert.equal(q.journal.diagnostic().unsafe,true);
});
test('construction and closure keep primary uncertainty separate from owned-close failure',()=>{
  const f=fixture({closeFails:true});const t=f.journal.before({kind:'JOURNEY_WRITE',paths:f.manifest.seedPaths,requestSha256:'a'.repeat(64)});
  assert.ok(t);assert.throws(()=>f.journal.close());assert.equal(f.closes(),1);
  assert.equal(f.journal.diagnostic().primary,'UNCONFIRMED_COMMIT');assert.deepEqual(f.journal.diagnostic().closure,['WRITER_CLOSE']);
  let closed=0;assert.throws(()=>createDocumentIntakeRuntimeJournal({startedAtMs:Date.now(),writer:{create(){throw Error('fake-primary');},append(){},close(){closed++;throw Error('fake-close');}}}),
    error=>error.primary==='PERSIST'&&error.closure[0]==='WRITER_CLOSE');assert.equal(closed,1);
});
