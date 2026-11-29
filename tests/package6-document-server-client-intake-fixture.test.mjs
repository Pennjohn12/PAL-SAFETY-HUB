import test from 'node:test';
import assert from 'node:assert/strict';
import {createDocumentServerClientIntakeFixture} from '../tools/package6-document-server-client-intake-fixture.mjs';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
import {loadDocumentHost,createDocumentServerFixture} from './helpers/package6-document-server-fixture.mjs';

function setup(){
  const contract=createDocumentServerClientIntakeFixture({startedAtMs:Date.now()}),fixture=createDocumentServerFixture();
  fixture.rows.clear();for(const row of contract.seedEntries(fixture.options.Timestamp))fixture.rows.set(row.path,row.data);
  fixture.enable();const host=loadDocumentHost(buildDocumentInitiationSource())(fixture.options);
  return {contract,fixture,host};
}
async function run(s){
  for(const row of s.contract.cases){
    let result;try{result={data:await s.host[row.route]({data:row.data})};}catch(error){result={code:'functions/'+error.code};}
    s.contract.assertOutcome(row.id,result);
  }
}
const snapshots=s=>[...s.fixture.rows].map(([path,data])=>({path,data}));
test('actual current44 host satisfies finite ordinary update and denial contract with injected ports, not native acceptance',async()=>{
  const s=setup();await run(s);
  s.contract.assertFinalSnapshots(snapshots(s),value=>value instanceof s.fixture.options.Timestamp);
  assert.equal(s.fixture.mutations.length,1);assert.equal(s.fixture.mutations[0].kind,'update');
  assert.equal(s.fixture.mutations[0].path,s.contract.manifest.applicationWritePath);
  assert.deepEqual(Object.keys(s.fixture.mutations[0].value).sort(),s.contract.manifest.applicationWriteKeys);
  assert.equal(s.fixture.calls.filter(([kind])=>['auth','storage','https','sdk'].includes(kind)).length,0);
  assert.ok(s.fixture.calls.filter(([kind])=>kind==='read').every(([,path])=>s.contract.manifest.seedPaths.includes(path)));
  assert.deepEqual(s.contract.diagnostic(),{matched:8,total:8,unsafe:false,snapshotsVerified:true,complete:true,nativeQualified:false,executionReady:false,
    missing:['NATIVE_HTTP_CLIENT_AND_SERVER_RUN','NATIVE_COMMIT_AND_NO_EXTRA_WRITE_WITNESS','EXACT_BACKEND_ISOLATION_AND_CLEANUP','FRESH_EXACT_EXECUTION_APPROVAL']});
});
test('result extra private data, wrong denial and reordered/repeated cases fail closed',async()=>{
  for(const mutate of [x=>({...x,data:{...x.data,privateMarker:'leak'}}),x=>({...x,data:{...x.data,intake:{...x.data.intake,w4Form:{leak:true}}}}),()=>({code:'functions/unavailable'})]){
    const s=setup(),row=s.contract.cases[0],result={data:await s.host[row.route]({data:row.data})};
    assert.throws(()=>s.contract.assertOutcome(row.id,mutate(result)),/FIXTURE_DENIED/);assert.equal(s.contract.diagnostic().unsafe,true);
  }
  const s=setup();assert.throws(()=>s.contract.assertOutcome('update-basic',{}),/FIXTURE_DENIED/);
});
test('final snapshots require exact three records, preserved private sentinels and no denial mutation',async()=>{
  for(const mutate of [rows=>rows.pop(),rows=>rows.push(rows[0]),rows=>rows[1].data.name='unauthorized',
    rows=>delete rows[0].data.w4Form,rows=>rows[0].data.extra='unexpected',rows=>rows[0].data.updatedAt={toMillis:()=>Date.now()}]){
    const s=setup();await run(s);const rows=snapshots(s);mutate(rows);
    assert.throws(()=>s.contract.assertFinalSnapshots(rows,x=>x instanceof s.fixture.options.Timestamp),/FIXTURE_DENIED/);
  }
});
test('contract is finite, detached, immutable and has no setup or native qualification side effects',()=>{
  const s=setup();assert.equal(s.contract.manifest.seedCount,3);assert.equal(s.contract.manifest.applicationWriteCount,1);
  assert.equal(s.contract.manifest.caseCount,8);assert.equal(s.contract.manifest.executionReady,false);
  assert.throws(()=>{s.contract.cases[1].data.payload.name='change';},TypeError);
  const first=s.contract.seedEntries(s.fixture.options.Timestamp);first[0].data.name='changed';
  assert.equal(s.contract.seedEntries(s.fixture.options.Timestamp)[0].data.name,'Synthetic Initial');
  assert.throws(()=>s.contract.assertFinalSnapshots(snapshots(s),()=>true),/FIXTURE_DENIED/);
  for(const startedAtMs of [NaN,-1,1.1,Infinity,8640000000000000])assert.throws(()=>createDocumentServerClientIntakeFixture({startedAtMs}),/FIXTURE_DENIED/);
});
