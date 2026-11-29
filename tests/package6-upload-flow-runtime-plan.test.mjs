import test from 'node:test';
import assert from 'node:assert/strict';
import {prepareUploadFlowRuntimePlan,uploadFlowDocumentPaths,validateUploadFlowWritePaths,bindUploadFlowObjectObservation,createUploadFlowQualificationJournal,planUploadFlowExpectedRecord} from '../tools/package6-upload-flow-runtime-plan.mjs';
const owner='p6upload-'+'a'.repeat(32),nowMillis=Date.parse('2026-11-05T07:00:00.123Z');
class Timestamp{
  constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}
  static fromDate(date){const millis=date.getTime(),seconds=Math.floor(millis/1000);return new Timestamp(seconds,(millis-seconds*1000)*1000000);}
}
const prepare=()=>prepareUploadFlowRuntimePlan({owner,nowMillis,Timestamp});
const audit='sensitiveVaultAuditEvents/12345678-1234-1234-1234-123456789abc';
const observation=(p,index=0)=>({...p.objects[index],generation:'123',size:p.expectedBytes.size,contentType:p.expectedBytes.contentType,sha256:p.expectedBytes.sha256});

test('current-source fixture has two exact seeds five bounded documents two objects and explicit unready gates',()=>{
  const p=prepare();assert.equal(p.project,'pal-safety-hub-staging');assert.equal(p.seeds.length,2);
  assert.deepEqual(p.absentBeforeSeed,p.fixedPaths);assert.equal(uploadFlowDocumentPaths(p,audit).length,5);
  assert.equal(p.maxWrittenAuditPaths,1);assert.equal(p.objects.length,2);assert.notEqual(p.objects[0].bucket,p.objects[1].bucket);
  assert.equal(p.seeds[0].data.publicAccess.expiresAt instanceof Timestamp,true);
  assert.equal(p.seeds[0].data.publicAccess.expiresAt.seconds,Math.floor((nowMillis+60000)/1000));
  assert.equal(p.seeds[0].data.publicAccess.expiresAt.nanoseconds,123000000);
  assert.equal(p.seeds[1].data.path,p.objects[0].path);assert.equal(p.seeds[1].data.size,Buffer.byteLength(p.expectedBytes.utf8));
  assert.equal(p.seeds[0].data.payrollIdFiles,undefined);assert.equal(p.seeds[0].data.payrollIdNotes,undefined);
  assert.equal(p.executionReady,false);assert.equal(p.ownershipQualified,false);assert.equal(p.cleanupReady,false);
  assert.equal(p.missingContracts.length,5);assert.equal(Object.isFrozen(p.seeds[1].data),true);
});

test('fixture rejects malformed ownership clock Timestamp and accessor input without guessing a native value',()=>{
  for(const value of [owner+'\n','other','p6upload-'+'A'.repeat(32)])assert.throws(()=>prepareUploadFlowRuntimePlan({owner:value,nowMillis,Timestamp}));
  for(const value of [NaN,-1,1.5,253402300739001])assert.throws(()=>prepareUploadFlowRuntimePlan({owner,nowMillis:value,Timestamp}));
  class Forged{static fromDate(){return {seconds:0,nanoseconds:0};}}
  class Wrong extends Timestamp{static fromDate(){return new Wrong(0,0);}}
  for(const Type of [Forged,Wrong,{},undefined])assert.throws(()=>prepareUploadFlowRuntimePlan({owner,nowMillis,Timestamp:Type}));
  let touched=0;assert.throws(()=>prepareUploadFlowRuntimePlan({owner,nowMillis,get Timestamp(){touched++;return Timestamp;}}));assert.equal(touched,0);
});

test('path matrix distinguishes reference construction and empty replay from witnessed write admission',()=>{
  const p=prepare();assert.deepEqual(validateUploadFlowWritePaths(p,[]),{writing:false,writeCount:0,ownershipCredit:false});
  assert.deepEqual(validateUploadFlowWritePaths(p,p.fixedPaths.slice(0,3)),{writing:true,writeCount:3,ownershipCredit:false});
  assert.deepEqual(validateUploadFlowWritePaths(p,[p.fixedPaths[1],p.fixedPaths[3],audit],audit),{writing:true,writeCount:3,ownershipCredit:false});
  for(const paths of [[audit],[p.fixedPaths[0],p.fixedPaths[0]],[...p.fixedPaths],['newHireIntakes/other'],['users/admin']])assert.throws(()=>validateUploadFlowWritePaths(p,paths));
  assert.throws(()=>validateUploadFlowWritePaths(p,[audit.replace('abc','abd')],audit));
  for(const path of [audit+'\n',audit+'/nested','sensitiveVaultAuditEvents/guess'])assert.throws(()=>uploadFlowDocumentPaths(p,path));
  assert.throws(()=>uploadFlowDocumentPaths({...p},audit));
});

test('source and copy observations bind exact bucket path bytes hash type and safe generation without ownership credit',()=>{
  const p=prepare();for(const index of [0,1]){
    const row=observation(p,index),bound=bindUploadFlowObjectObservation(p,row);assert.equal(bound.object.path,row.path);assert.equal(bound.ownershipCredit,false);
    for(const patch of [{bucket:'other'},{path:row.path+'/other'},{generation:'9007199254740993'},{generation:'0123'},
      {generation:'0'},{generation:'123\n'},{generation:123},{size:row.size+1},{contentType:'text/plain'},{sha256:'b'.repeat(64)}]){
      assert.throws(()=>bindUploadFlowObjectObservation(p,{...row,...patch}));
    }
    assert.throws(()=>bindUploadFlowObjectObservation(p,{...row,downloadUrl:'synthetic'}));
  }
});

test('qualification journal records bounded intent before writes without request secrets or ownership claims',()=>{
  const p=prepare(),lines=[];
  const journal=createUploadFlowQualificationJournal(p,{create:line=>{lines.push(line);return true;},append:line=>{lines.push(line);return true;}});
  const header=JSON.parse(lines[0]);assert.equal(header.scope,'P6_UPLOAD_FLOW_PLANNED_ONLY');
  assert.deepEqual(header.objects,p.objects);assert.equal(header.maxDocumentPaths,5);assert.equal(header.maxWrittenAuditPaths,1);
  assert.equal(header.seedPaths.length,2);assert.equal(journal.reserveAuditWrite(audit),true);
  assert.equal(journal.reserveAuditWrite(audit),false);assert.equal(lines.length,2);
  assert.throws(()=>journal.reserveAuditWrite(audit.replace('abc','abd')));assert.equal(lines.length,2);
  assert.equal(lines.join('').includes(p.request.token),false);assert.equal(lines.join('').includes(p.request.grantToken),false);
  assert.equal(lines.join('').includes(p.request.notes),false);assert.equal(p.cleanupReady,false);
});

test('failed or asynchronous journal durability acknowledgement cannot admit an audit or retry append',()=>{
  const p=prepare();for(const result of [false,undefined,Promise.resolve(true)]){
    assert.throws(()=>createUploadFlowQualificationJournal(p,{create:()=>result,append:()=>assert.fail('must not append')}));
    let calls=0;const journal=createUploadFlowQualificationJournal(p,{create:()=>true,append:()=>{calls++;return result;}});
    assert.throws(()=>journal.reserveAuditWrite(audit));assert.throws(()=>journal.reserveAuditWrite(audit));assert.equal(calls,1);
  }
  let calls=0;const journal=createUploadFlowQualificationJournal(p,{create:()=>true,append:()=>{calls++;throw Error('PRIVATE IO');}});
  assert.throws(()=>journal.reserveAuditWrite(audit),/^Error: P6_UPLOAD_FLOW_PLAN_DENIED$/);
  assert.throws(()=>journal.reserveAuditWrite(audit));assert.equal(calls,1);
  assert.throws(()=>createUploadFlowQualificationJournal(p,{create:()=>{throw Error('PRIVATE IO');},append:()=>true}),/^Error: P6_UPLOAD_FLOW_PLAN_DENIED$/);
});

test('reentrant append remains poisoned even if the injected port swallows its nested failure',()=>{
  const p=prepare();let journal,calls=0;
  journal=createUploadFlowQualificationJournal(p,{create:()=>true,append:()=>{calls++;assert.throws(()=>journal.reserveAuditWrite(audit));return true;}});
  assert.throws(()=>journal.reserveAuditWrite(audit));assert.throws(()=>journal.reserveAuditWrite(audit));assert.equal(calls,1);
});

const deleted=Object.freeze({syntheticDelete:true}),serverTime=Object.freeze({syntheticServerTime:true});
const mutationPorts={isDelete:value=>value===deleted,isServerTimestamp:value=>value===serverTime,isTimestamp:value=>value instanceof Timestamp};
test('upload expected merge preserves private notes while queue-error deletion removes only that field',()=>{
  const previous={payrollIdNotes:'Synthetic private note',payrollIdFiles:[],version:1,updatedAt:new Timestamp(1,123)};
  const record={path:'synthetic',downloadable:false};
  const merged=planUploadFlowExpectedRecord({previous,kind:'set',merge:true,value:{payrollIdFiles:[record],version:1,updatedAt:serverTime}},mutationPorts);
  assert.equal(merged.payrollIdNotes,previous.payrollIdNotes);assert.equal(merged.updatedAt,serverTime);assert.deepEqual(merged.payrollIdFiles,[record]);
  assert.equal(previous.payrollIdFiles.length,0);assert.equal(previous.updatedAt.seconds,1);
  const grant={state:'scan-queue-failed',scanQueueError:'queue-failed',finalizationReceipt:{synthetic:true}};
  const updated=planUploadFlowExpectedRecord({previous:grant,kind:'update',merge:false,value:{state:'scan-queued',scanQueueError:deleted,scanQueuedAt:serverTime}},mutationPorts);
  assert.equal(Object.hasOwn(updated,'scanQueueError'),false);assert.equal(updated.finalizationReceipt,grant.finalizationReceipt);assert.equal(updated.scanQueuedAt,serverTime);
  assert.equal(grant.scanQueueError,'queue-failed');
});

test('expected record planner refuses unsupported merge masks nested maps and invalid mutation existence',()=>{
  const base={previous:{existing:true},kind:'set',merge:true,value:{version:1}};
  for(const patch of [{kind:'delete'},{kind:'update',merge:true},{kind:'create',merge:false},{value:{'nested.field':1}},
    {value:{nested:{value:1}}},{value:{constructor:1}},{value:{get version(){throw Error('must not evaluate');}}}]){
    assert.throws(()=>planUploadFlowExpectedRecord({...base,...patch},mutationPorts));
  }
  assert.throws(()=>planUploadFlowExpectedRecord({...base,kind:'update',merge:false,previous:null},mutationPorts));
  assert.throws(()=>planUploadFlowExpectedRecord({...base,kind:'create',merge:false,previous:null,value:{gone:deleted}},mutationPorts));
  assert.deepEqual(planUploadFlowExpectedRecord({...base,merge:false,value:{replacement:1}},mutationPorts),{replacement:1});
});
