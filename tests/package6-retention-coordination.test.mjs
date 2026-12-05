import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url),{planRetentionReservation:reserve,planRetentionHold:hold,inspectRetentionReservation:inspect,planVaultRetentionChange:planVault}=require('../functions-public-intake/sensitive-retention-coordination-candidate');
const now=Date.parse('2026-11-02T00:00:00Z'),operationId='p6-retention-synthetic01';
const fixture=()=>({path:'quarantine/newHireIntakes/synthetic/payrollIdUploads/synthetic.pdf',type:'Social Security Card',retentionPolicyVersion:2,malwareScanStatus:'clean',identityVerifiedAt:'2026-01-01T00:00:00Z',objectIdentity:{path:'quarantine/newHireIntakes/synthetic/payrollIdUploads/synthetic.pdf',generation:'123',size:9,sha256:'a'.repeat(64),contentType:'application/pdf'}});

test('unknown retention lifecycle states cannot receive hold reservation or matching-deletion credit',()=>{
  for(const retentionState of ['deleting','unknown','active','deleted','',null,false,{},[]]){
    const record={...fixture(),retentionState};
    assert.throws(()=>reserve({record,operationId,now}));
    assert.throws(()=>hold({record,kind:'legalHold'}));
    assert.deepEqual(inspect({record,operationId,now}),{matches:false,deletionAuthorized:false});
  }
  assert.equal(hold({record:fixture(),kind:'legalHold'}).record.legalHold,true);
});
test('hold before reserve denies reservation; hold after reserve invalidates exact prior witness',()=>{
  for(const kind of ['legalHold','hrHold']){const held=hold({record:fixture(),kind});assert.throws(()=>reserve({record:held.record,operationId,now}));
    const reserved=reserve({record:fixture(),operationId,now});assert.equal(inspect({...reserved,operationId,now}).matches,true);
    const changed=hold({record:reserved.record,kind});assert.equal(changed.record[kind],true);assert.equal(changed.record.retentionCoordination.revision,2);assert.equal(inspect({...changed,operationId,now}).matches,false);assert.equal(changed.deletionAuthorized,false);}
});
test('reservation replay is stable and conflicting operation or record changes cannot reuse it',()=>{
  const initial=fixture(),a=reserve({record:initial,operationId,now}),b=reserve({...a,operationId,now});
  assert.equal(b.replayed,true);assert.deepEqual(a.record,b.record);assert.equal(initial.retentionCoordination,undefined);
  assert.throws(()=>reserve({...a,operationId:'p6-retention-synthetic02',now}));
  for(const mutate of [r=>r.objectIdentity.generation='124',r=>r.type='different',r=>r.hrHold=true,r=>r.path+='other']){const record=structuredClone(a.record);mutate(record);assert.equal(inspect({record,operationId,now}).matches,false);}
});
test('malformed holds coordination revision ambiguous timestamps and deleted records refuse preparation',()=>{
  for(const mutate of [r=>r.legalHold='true',r=>r.retentionCoordination={version:1,revision:2,phase:'deleting'},r=>r.retentionState='deleted',r=>r.uploadedAt=new Date(),r=>r.retentionCoordination={version:1,revision:Number.MAX_SAFE_INTEGER,phase:'reserved'}]){
    const record=fixture();mutate(record);assert.throws(()=>reserve({record,operationId,now}));assert.throws(()=>hold({record,kind:'hrHold'}));}
  assert.throws(()=>hold({record:fixture(),kind:'releaseHold'}));
  assert.throws(()=>reserve({record:fixture(),operationId}));
});
test('reservation eligibility never authorizes Storage dispatch and policy periods remain untouched',()=>{
  const record=reserve({record:fixture(),operationId,now}).record;
  assert.deepEqual(inspect({record,operationId,now}),{matches:true,deletionAuthorized:false});
  assert.throws(()=>reserve({record:{...fixture(),identityVerifiedAt:'2026-11-01T23:59:00Z'},operationId,now}));
});

test('exact vault projection preserves other records and returns only a private field patch',()=>{
  class TimestampStandIn{toMillis(){return 123;}}
  const record=fixture(),other={path:'unrelated preserved legacy row',notes:'synthetic preserved',uploadedAt:new TimestampStandIn()},vault={payrollIdFiles:[other,record],payrollIdNotes:'synthetic private note',version:1};
  const reserved=planVault({vault,objectIdentity:record.objectIdentity,change:{kind:'reserve',operationId,now}});
  assert.deepEqual(Object.keys(reserved.patch),['payrollIdFiles']);assert.deepEqual(reserved.patch.payrollIdFiles[0],other);assert.equal(vault.payrollIdFiles[1].retentionCoordination,undefined);
  assert.equal(reserved.patch.payrollIdFiles[0],other);assert.ok(reserved.patch.payrollIdFiles[0].uploadedAt instanceof TimestampStandIn);
  const held=planVault({vault:{...vault,...reserved.patch},objectIdentity:record.objectIdentity,change:{kind:'add-hold',holdKind:'hrHold'}});
  assert.equal(held.patch.payrollIdFiles[1].hrHold,true);assert.equal(held.patch.payrollIdFiles[1].retentionCoordination.phase,'cancelled-by-hold');assert.equal(held.deletionAuthorized,false);
});
test('vault projection refuses duplicate missing replaced or malformed targets rather than choosing a convenient record',()=>{
  const record=fixture(),change={kind:'add-hold',holdKind:'legalHold'};
  for(const vault of [{},{payrollIdFiles:[]},{payrollIdFiles:[record,record]},{payrollIdFiles:[{...record,objectIdentity:{...record.objectIdentity,generation:'124'}}]}]){
    assert.throws(()=>planVault({vault,objectIdentity:record.objectIdentity,change}));
  }
  assert.throws(()=>planVault({vault:{payrollIdFiles:[record]},objectIdentity:record.objectIdentity,change:{kind:'release-hold'}}));
});
test('coordination revision exhaustion cannot emit a new record that its own validator rejects',()=>{
  const record=reserve({record:fixture(),operationId,now}).record;record.retentionCoordination.revision=Number.MAX_SAFE_INTEGER-1;
  assert.equal(reserve({record,operationId,now}).replayed,true); // no increment
  assert.throws(()=>hold({record,kind:'hrHold'}));
  const cancelled={...fixture(),retentionCoordination:{version:1,revision:Number.MAX_SAFE_INTEGER-1,phase:'cancelled-by-hold'}};
  assert.throws(()=>reserve({record:cancelled,operationId,now}));
});

class NativeTimestampStandIn{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}}
test('explicit Timestamp projection preserves target field types through reservation replay and hold patches',()=>{
  const TimestampType=NativeTimestampStandIn,record={...fixture(),scanQueuedAt:new TimestampType(1700000000,123456789)};
  const reserved=reserve({record,operationId,now,TimestampType});assert.equal(reserved.record.scanQueuedAt,record.scanQueuedAt);
  assert.equal(reserve({...reserved,operationId,now,TimestampType}).replayed,true);
  const changed=planVault({vault:{payrollIdFiles:[reserved.record]},objectIdentity:record.objectIdentity,change:{kind:'add-hold',holdKind:'legalHold'},TimestampType});
  assert.equal(changed.patch.payrollIdFiles[0].scanQueuedAt,record.scanQueuedAt);assert.equal(changed.patch.payrollIdFiles[0].legalHold,true);
  assert.equal(changed.deletionAuthorized,false);
});
test('nanosecond timestamp drift invalidates a reservation even when millisecond projections would match',()=>{
  const TimestampType=NativeTimestampStandIn,record=reserve({record:{...fixture(),scanQueuedAt:new TimestampType(1700000000,1)},operationId,now,TimestampType}).record;
  assert.equal(inspect({record,operationId,now,TimestampType}).matches,true);
  record.scanQueuedAt=new TimestampType(1700000000,2);assert.equal(inspect({record,operationId,now,TimestampType}).matches,false);
  record.scanQueuedAt={seconds:1700000000,nanoseconds:1};assert.equal(inspect({record,operationId,now,TimestampType}).matches,false); // ordinary map is not a native Timestamp
});
test('timestamp support refuses missing type invalid ranges and duck typed provider values',()=>{
  const TimestampType=NativeTimestampStandIn;
  assert.throws(()=>reserve({record:{...fixture(),scanQueuedAt:new TimestampType(1,0)},operationId,now}));
  for(const timestamp of [new TimestampType(1,-1),new TimestampType(1,1000000000),new TimestampType(1,0.5),new TimestampType(-62135596801,0),new TimestampType(253402300800,0),new TimestampType(NaN,0),{toMillis:()=>123},new Date()])assert.throws(()=>reserve({record:{...fixture(),scanQueuedAt:timestamp},operationId,now,TimestampType}));
  assert.throws(()=>reserve({record:fixture(),operationId,now,TimestampType:{}}));
});
test('operation IDs reject terminal control characters without changing stable valid reservation replay',()=>{
  const valid=reserve({record:fixture(),operationId,now});
  assert.equal(inspect({...valid,operationId,now}).matches,true);
  assert.equal(reserve({...valid,operationId,now}).replayed,true);
  for(const suffix of ['\n','\r','\r\n','\0']){
    const bad=operationId+suffix;
    assert.throws(()=>reserve({record:fixture(),operationId:bad,now}));
    assert.throws(()=>reserve({...valid,operationId:bad,now}));
    assert.deepEqual(inspect({...valid,operationId:bad,now}),{matches:false,deletionAuthorized:false});
    const corrupted={...valid.record,retentionCoordination:{...valid.record.retentionCoordination,operationId:bad}};
    assert.deepEqual(inspect({record:corrupted,operationId,now}),{matches:false,deletionAuthorized:false});
  }
});
