import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url),{createSensitiveRetentionWriter}=require('../functions-public-intake/sensitive-retention-writer-candidate');
const {inspectRetentionReservation}=require('../functions-public-intake/sensitive-retention-coordination-candidate');
class Timestamp{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}}
const version=new Timestamp(1700000000,123456789),clock=Date.parse('2026-11-03T00:00:00Z');
const identity=()=>({path:'quarantine/newHireIntakes/synthetic/payrollIdUploads/synthetic.pdf',generation:'123',size:9,sha256:'a'.repeat(64),contentType:'application/pdf'});
const record=()=>({path:identity().path,objectIdentity:identity(),type:'Social Security Card',retentionPolicyVersion:2,malwareScanStatus:'clean',identityVerifiedAt:'2026-01-01T00:00:00Z'});
const request=()=>({intakeId:'synthetic',operationId:'p6-retention-synthetic01',kind:'add-hold',holdKind:'legalHold',objectIdentity:identity(),expectedVersion:version,purpose:'Synthetic hold qualification'});
function fixture(){
  const rows=new Map([['sensitiveIntakeVaults/synthetic',{payrollIdFiles:[record(),{path:'preserved-other',privateNote:'synthetic'}],privateNote:'untouched'}],['users/syntheticActor',{enabled:true}]]);
  const f={rows,writes:[],calls:0,authorizations:0,mode:'enabled',project:'pal-safety-hub-staging',snapshotVersion:version,failCommit:false,loseAck:false,retry:false};
  f.db={projectId:'pal-safety-hub-staging',doc:path=>({path}),runTransaction:async callback=>{
    f.calls++;
    const attempt=async()=>{const staged=[];let writing=false;const tx={
      get:async ref=>{assert.equal(writing,false,'all reads before writes');const data=rows.get(ref.path);if(f.onRead)await f.onRead(ref.path);return {exists:data!==undefined,data:()=>data,updateTime:f.snapshotVersion};},
      update:(ref,patch,precondition)=>{writing=true;assert.deepEqual(precondition,{lastUpdateTime:f.snapshotVersion});staged.push([ref.path,{...rows.get(ref.path),...patch}]);},
      create:(ref,data)=>{writing=true;if(f.failAuditStage)throw Error('synthetic audit staging failed');assert.equal(rows.has(ref.path),false);staged.push([ref.path,data]);},
      set:(ref,data)=>{writing=true;staged.push([ref.path,data]);}};
      const result=await callback(tx);return {result,staged};};
    if(f.retry){f.retry=false;await attempt();if(f.beforeRetry)f.beforeRetry();}
    const {result,staged}=await attempt();
    if(f.failCommit)throw Error('synthetic provider private detail');
    for(const [path,data]of staged)rows.set(path,data);f.writes.push(...staged);
    if(staged.length)f.snapshotVersion=new Timestamp(version.seconds,version.nanoseconds+1);
    if(f.afterCommit)f.afterCommit();
    if(f.loseAck)throw Error('synthetic lost response');return result;
  }};
  f.options={db:f.db,TimestampType:Timestamp,readActivationMode:()=>f.mode,readProjectId:()=>f.project,now:()=>clock,
    authorizeInTransaction:async(reader,binding)=>{f.authorizations++;const profile=await reader.get(f.db.doc('users/'+binding.actorUid));if(f.onAuthorize)await f.onAuthorize(binding);return {allowed:profile.data()?.enabled===true,actorUid:binding.actorUid};}};
  f.writer=createSensitiveRetentionWriter(f.options);return f;
}
const denied=(f,input=request(),actor='syntheticActor')=>assert.rejects(f.writer.change(input,actor),/^Error: P6_RETENTION_COORDINATION_DENIED$/);

test('historical hold confirmation requires a valid current audit head but does not mistake a later event for receipt drift',async()=>{
  for(const head of [undefined,{version:2,eventHash:'a'.repeat(64)},{version:1,eventHash:'bad'}]){
    const f=fixture();await f.writer.change(request(),'syntheticActor');
    if(head===undefined)f.rows.delete('sensitiveVaultAuditState/head');else f.rows.set('sensitiveVaultAuditState/head',head);
    const before=f.writes.length;await denied(f);assert.equal(f.writes.length,before);assert.equal(f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0].legalHold,true);
  }
  const f=fixture();await f.writer.change(request(),'syntheticActor');
  f.rows.set('sensitiveVaultAuditState/head',{version:1,eventId:'later-synthetic-event',eventHash:'b'.repeat(64),updatedAt:'2026-11-03T00:00:01.000Z'});
  assert.deepEqual(await f.writer.change(request(),'syntheticActor'),{status:'previously-recorded',deletionAuthorized:false});assert.equal(f.writes.length,3);
});

test('unknown retention lifecycle state cannot be overwritten by a newly audited hold or reservation',async()=>{
  for(const retentionState of ['deleting','unknown',null])for(const kind of ['add-hold','reserve']){
    const f=fixture();f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0].retentionState=retentionState;
    await denied(f,{...request(),kind});assert.equal(f.writes.length,0);
    assert.equal(f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0].retentionState,retentionState);
  }
});
test('trusted exact hold atomically patches private target and existing chained audit with native version precondition',async()=>{
  const f=fixture(),before=f.rows.get('sensitiveIntakeVaults/synthetic'),other=before.payrollIdFiles[1];
  assert.deepEqual(await f.writer.change(request(),'syntheticActor'),{status:'recorded',deletionAuthorized:false});
  const vault=f.rows.get('sensitiveIntakeVaults/synthetic');assert.equal(vault.payrollIdFiles[0].legalHold,true);assert.equal(vault.payrollIdFiles[1],other);assert.equal(vault.privateNote,'untouched');assert.equal(before.payrollIdFiles[0].legalHold,undefined);
  assert.equal(f.writes.length,3);const audit=f.writes.find(([path])=>path.startsWith('sensitiveVaultAuditEvents/'))[1];
  assert.equal(audit.action,'manual-review');assert.match(audit.reason,/^coordination:add-hold:legalHold:[a-f0-9]{64}$/);assert.equal(audit.actorUid,'syntheticActor');assert.equal(audit.occurredAt,'2026-11-03T00:00:00.000Z');assert.equal(f.rows.get('sensitiveVaultAuditState/head').eventHash,audit.eventHash);
});
test('disabled wrong project missing authorizer and current UID denial cannot reach a write',async()=>{
  for(const mutate of [f=>f.mode='disabled',f=>f.project='different',f=>f.db.projectId='different',f=>f.rows.set('users/syntheticActor',{enabled:false})]){const f=fixture();mutate(f);await denied(f);assert.equal(f.writes.length,0);}
  const f=fixture();assert.throws(()=>createSensitiveRetentionWriter({...f.options,authorizeInTransaction:undefined}));await denied(f,request(),'anotherActor');assert.equal(f.writes.length,0);
});
test('wrong path replacement identity duplicate records and nanosecond version changes are rejected',async()=>{
  for(const mutate of [f=>f.snapshotVersion=new Timestamp(version.seconds,version.nanoseconds+1),f=>f.snapshotVersion={...version},f=>f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles.push(record()),f=>f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0].objectIdentity.generation='124']){const f=fixture();mutate(f);await denied(f);assert.equal(f.writes.length,0);}
  const f=fixture(),r=request();r.objectIdentity.path=r.objectIdentity.path.replace('/synthetic/','/other/');await denied(f,r);assert.equal(f.calls,0);
});
test('lost acknowledgement explicit replay confirms historical audit without new writes and rejects changed bindings',async()=>{
  const f=fixture();f.loseAck=true;await denied(f);assert.equal(f.writes.length,3);f.loseAck=false;
  assert.deepEqual(await f.writer.change(request(),'syntheticActor'),{status:'previously-recorded',deletionAuthorized:false});assert.equal(f.writes.length,3);
  for(const mutate of [r=>r.purpose='Changed review reason',r=>r.holdKind='hrHold',r=>r.expectedVersion=new Timestamp(version.seconds,1),r=>r.objectIdentity.generation='124']){const r=request();mutate(r);await denied(f,r);assert.equal(f.writes.length,3);}
  f.rows.set('users/syntheticActor',{enabled:false});await denied(f);assert.equal(f.writes.length,3);
});

test('fresh read-only hold confirmation resolves lost acknowledgement but never creates a missing receipt or resends',async()=>{
  const f=fixture();f.loseAck=true;await denied(f);assert.equal(f.writes.length,3);f.loseAck=false;
  const fresh=createSensitiveRetentionWriter(f.options),before=f.writes.length;
  assert.deepEqual(await fresh.confirm(request(),'syntheticActor'),{status:'previously-recorded',deletionAuthorized:false});
  assert.equal(f.writes.length,before);assert.equal(f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0].legalHold,true);
  const absent=fixture();await assert.rejects(absent.writer.confirm(request(),'syntheticActor'),/^Error: P6_RETENTION_COORDINATION_DENIED$/);
  assert.equal(absent.writes.length,0);assert.equal(absent.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0].legalHold,undefined);
});

test('read-only confirmation requires current authority exact old binding and coherent receipt without repairing evidence',async()=>{
  for(const mutate of [f=>f.rows.set('users/syntheticActor',{enabled:false}),f=>f.rows.delete('sensitiveVaultAuditState/head'),
    f=>{const key=f.writes.find(([path])=>path.startsWith('sensitiveVaultAuditEvents/'))[0];f.rows.set(key,{...f.rows.get(key),eventHash:'f'.repeat(64)});},
    f=>f.mode='disabled']){
    const f=fixture();await f.writer.change(request(),'syntheticActor');mutate(f);const before=f.writes.length;
    await assert.rejects(f.writer.confirm(request(),'syntheticActor'),/^Error: P6_RETENTION_COORDINATION_DENIED$/);assert.equal(f.writes.length,before);
  }
  const f=fixture();await f.writer.change(request(),'syntheticActor');
  await assert.rejects(f.writer.confirm({...request(),purpose:'Different historical purpose'},'syntheticActor'),/^Error: P6_RETENTION_COORDINATION_DENIED$/);
  assert.equal(f.writes.length,3);
});

test('historical reservation confirmation does not assert current deletion authority after a later audited hold',async()=>{
  const f=fixture(),reserve={...request(),kind:'reserve'};await f.writer.change(reserve,'syntheticActor');
  await f.writer.change({...request(),operationId:'p6-retention-synthetic02',expectedVersion:f.snapshotVersion},'syntheticActor');
  const before=f.writes.length,held=f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0];
  assert.equal(held.legalHold,true);assert.equal(held.retentionCoordination.phase,'cancelled-by-hold');
  assert.deepEqual(await f.writer.confirm(reserve,'syntheticActor'),{status:'previously-recorded',deletionAuthorized:false});
  assert.equal(f.writes.length,before);assert.equal(held.legalHold,true);assert.equal(held.retentionCoordination.phase,'cancelled-by-hold');
});
test('forged partial or modified audit receipts never confirm historical operations',async()=>{
  for(const mutate of [data=>delete data.reason,data=>data.eventHash='b'.repeat(64),data=>data.actorUid='other',data=>data.extra=true]){const f=fixture();await f.writer.change(request(),'syntheticActor');const path=f.writes.find(([p])=>p.startsWith('sensitiveVaultAuditEvents/'))[0];const stored={...f.rows.get(path)};mutate(stored);f.rows.set(path,stored);await denied(f);assert.equal(f.writes.length,3);}
});
test('failed transaction commits nothing and retry reauthorizes current assignment rather than reusing old decision',async()=>{
  const f=fixture();f.failCommit=true;await denied(f);assert.equal(f.writes.length,0);assert.equal(f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0].legalHold,undefined);
  const retry=fixture();retry.retry=true;retry.beforeRetry=()=>retry.rows.set('users/syntheticActor',{enabled:false});await denied(retry);assert.equal(retry.authorizations,2);assert.equal(retry.writes.length,0);
});

test('reservation retry cannot overwrite a newly committed hold or refresh its expected version implicitly',async()=>{
  for(const refresh of [false,true]){
    const f=fixture(),input={...request(),kind:'reserve'};delete input.holdKind;
    f.retry=true;f.beforeRetry=()=>{
      const vault=f.rows.get('sensitiveIntakeVaults/synthetic');
      f.rows.set('sensitiveIntakeVaults/synthetic',{...vault,payrollIdFiles:[{...vault.payrollIdFiles[0],hrHold:true},vault.payrollIdFiles[1]]});
      f.snapshotVersion=new Timestamp(version.seconds,version.nanoseconds+1);
      // Even caller mutation while the transaction retries cannot replace the
      // version copied at dispatch. A genuinely fresh explicit request below
      // also denies because the current record is held.
      if(refresh)input.expectedVersion=f.snapshotVersion;
    };
    await denied(f,input);assert.equal(f.authorizations,2);assert.equal(f.writes.length,0);
    const held=f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0];
    assert.equal(held.hrHold,true);assert.equal(held.retentionCoordination,undefined);
    await denied(f,{...request(),kind:'reserve',expectedVersion:f.snapshotVersion});
    assert.equal(f.writes.length,0);assert.equal(held.hrHold,true);
    assert.equal([...f.rows.keys()].filter(path=>path.startsWith('sensitiveVaultAuditEvents/')).length,0);
  }
});
test('caller mutation during authorization cannot change frozen operation; activation drift cannot report success',async()=>{
  const f=fixture(),r=request();f.onAuthorize=binding=>{assert.ok(Object.isFrozen(binding.expectedVersion));assert.ok(Object.isFrozen(binding.objectIdentity));r.kind='reserve';r.holdKind='hrHold';r.objectIdentity.generation='999';};
  await f.writer.change(r,'syntheticActor');assert.equal(f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0].legalHold,true);
  const pre=fixture();pre.onAuthorize=()=>pre.mode='disabled';await denied(pre);assert.equal(pre.writes.length,0);
  const post=fixture();post.afterCommit=()=>post.mode='disabled';await denied(post);assert.equal(post.writes.length,3);assert.equal(post.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0].legalHold,true);
});
test('reservation and later hold serialize in same vault, never authorize deletion, and preserve strict ambiguous-state denial',async()=>{
  const f=fixture(),reserve={...request(),kind:'reserve'};delete reserve.holdKind;
  assert.deepEqual(await f.writer.change(reserve,'syntheticActor'),{status:'recorded',deletionAuthorized:false});
  const hold={...request(),operationId:'p6-retention-synthetic02',expectedVersion:f.snapshotVersion};await f.writer.change(hold,'syntheticActor');
  const target=f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0];assert.equal(target.retentionCoordination.phase,'cancelled-by-hold');assert.equal(target.retentionCoordination.revision,2);
  const other=fixture();other.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0].retentionCoordination={version:1,revision:1,phase:'deleting'};await denied(other);assert.equal(other.writes.length,0);
});
test('audit staging failure corrupt audit head and hold-before-reservation never produce an unaudited change',async()=>{
  for(const mutate of [f=>f.failAuditStage=true,f=>f.rows.set('sensitiveVaultAuditState/head',{version:1,eventHash:'invalid'}),f=>f.rows.set('sensitiveVaultAuditState/head',{version:2,eventHash:'b'.repeat(64)})]){
    const f=fixture();mutate(f);await denied(f);assert.equal(f.writes.length,0);assert.equal(f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0].legalHold,undefined);
  }
  const f=fixture();f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0].hrHold=true;await denied(f,{...request(),kind:'reserve'});assert.equal(f.writes.length,0);
});
test('simulated current-record scanner spread preserves a hold while changed content invalidates prior reservation without revision rewriting',async()=>{
  const f=fixture(),reserve={...request(),kind:'reserve'};await f.writer.change(reserve,'syntheticActor');
  const vault=f.rows.get('sensitiveIntakeVaults/synthetic'),reserved=vault.payrollIdFiles[0],revision=reserved.retentionCoordination.revision;
  assert.equal(inspectRetentionReservation({record:reserved,operationId:reserve.operationId,now:clock,TimestampType:Timestamp}).matches,true);
  // Simulates the source-reviewed spread shape used by current scanner writers;
  // this is NOT execution of those callbacks, a scanner, or native Firestore.
  vault.payrollIdFiles[0]={...reserved,scanQueueState:'result-recording',downloadable:false};
  assert.equal(vault.payrollIdFiles[0].retentionCoordination.revision,revision);
  assert.equal(inspectRetentionReservation({record:vault.payrollIdFiles[0],operationId:reserve.operationId,now:clock,TimestampType:Timestamp}).matches,false);
  f.snapshotVersion=new Timestamp(version.seconds,version.nanoseconds+2);
  await f.writer.change({...request(),operationId:'p6-retention-synthetic02',expectedVersion:f.snapshotVersion},'syntheticActor');
  const held=f.rows.get('sensitiveIntakeVaults/synthetic').payrollIdFiles[0];
  const afterScan={...held,malwareScanStatus:'clean',scanQueueState:'complete',downloadable:false,scanCompletedAt:'2026-11-03T00:00:01.000Z'};
  assert.equal(afterScan.legalHold,true);assert.equal(afterScan.retentionCoordination.phase,'cancelled-by-hold');
  assert.equal(inspectRetentionReservation({record:afterScan,operationId:reserve.operationId,now:clock,TimestampType:Timestamp}).matches,false);
});
test('terminal newlines carriage returns and NUL in literal routing or actor fields deny before authority or dispatch',async()=>{
  for(const suffix of ['\n','\r','\r\n','\0']){
    for(const field of ['actorUid','intakeId','operationId','holdKind']){
      const f=fixture(),input=request();let actor='syntheticActor';
      if(field==='actorUid')actor+=suffix;else input[field]+=suffix;
      await denied(f,input,actor);assert.equal(f.authorizations,0);assert.equal(f.calls,0);assert.equal(f.writes.length,0);
    }
  }
});
