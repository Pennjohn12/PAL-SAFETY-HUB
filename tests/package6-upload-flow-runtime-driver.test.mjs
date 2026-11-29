import test from 'node:test';
import assert from 'node:assert/strict';
import {createUploadAssemblyFixture,Stamp,SERVER,DELETE} from './helpers/package6-upload-runtime-fixture.mjs';
import {uploadProviderFixture} from './helpers/package6-upload-provider-fixture.mjs';
import {createUploadFlowFixtureDriver} from '../tools/package6-upload-flow-runtime-driver.mjs';
function fixture(hooks={}){
  const f=createUploadAssemblyFixture({allowDeletes:true}),assembly=f.create(),provider=uploadProviderFixture({assembly,allowCleanup:true,...hooks});
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const args={assembly,FirestoreType:Object.getPrototypeOf(f.db).constructor,Timestamp:Stamp,FieldValue:{serverTimestamp:()=>SERVER,delete:()=>DELETE},HttpsError,
    app:provider.app,provider:provider.provider,FileType:provider.options.FileType,StorageType:provider.options.StorageType,methods:provider.methods};
  return {f,assembly,provider,args,create:()=>createUploadFlowFixtureDriver(args)};
}
test('one actual entry/provider/driver flow creates quarantines scans replays validates and conditionally cleans only modeled data',async()=>{
  const g=fixture(),driver=g.create();assert.equal(g.f.calls(),0);assert.deepEqual(g.provider.calls,[]);
  await driver.seedAndCreate();assert.equal((await driver.finalize()).status,'quarantined');const writes=g.assembly.diagnostic().documentWrites;
  assert.equal((await driver.finalize()).status,'quarantined');assert.equal(g.assembly.diagnostic().documentWrites,writes);
  assert.equal((await driver.recordCleanScan()).status,'clean');const scanWrites=g.assembly.diagnostic().documentWrites;
  assert.equal((await driver.recordCleanScan()).status,'duplicate');assert.equal(g.assembly.diagnostic().documentWrites,scanWrites);
  assert.equal(g.f.rows.size,5);assert.equal(g.f.journal.length,8);assert.equal(g.provider.calls.filter(value=>value==='save').length,1);assert.equal(g.provider.calls.filter(value=>value==='copy').length,1);
  assert.equal((await driver.preview()).contentAndVersionsMatch,true);const result=await driver.cleanup();assert.equal(result.fixtureRecordsAbsent,true);assert.equal(result.nativeQualified,false);
  assert.equal(g.f.rows.size,0);assert.equal(g.provider.removed.size,2);assert.equal(driver.diagnostic().closed,true);assert.equal(driver.diagnostic().transportVerified,false);
  await assert.rejects(driver.finalize());assert.equal(g.provider.calls.filter(value=>value==='save').length,1);
});
test('wrong observed route refuses driver construction before seed or provider dispatch',()=>{
  const g=fixture();g.f.db._settings.port=8443;assert.throws(g.create,/PRIMARY_CONSTRUCT/);assert.equal(g.f.rows.size,0);assert.equal(g.f.calls(),0);assert.deepEqual(g.provider.calls,[]);
});
test('late consumed-stream failure after preview stays live at the cleanup gate',async()=>{
  const g=fixture(),driver=g.create();await driver.seedAndCreate();await driver.finalize();await driver.recordCleanScan();await driver.preview();
  g.provider.rawStreams[0].emit('error',Error('PRIVATE late stream'));await assert.rejects(driver.cleanup());
  assert.equal(g.f.rows.size,5);assert.equal(g.provider.removed.size,0);assert.equal(g.provider.calls.includes('delete'),false);driver.close();
});
test('public close during pending prefix read prevents finalization publication and retains owned work',async()=>{
  const g=fixture({holdStream:true}),driver=g.create();await driver.seedAndCreate();const pending=driver.finalize();
  for(let index=0;index<20&&g.provider.rawStreams.length===0;index++)await Promise.resolve();
  assert.equal(g.provider.rawStreams.length,1);assert.throws(()=>driver.close(),/CLOSE_FAILED/);await assert.rejects(pending,/PRIMARY_FINALIZE/);
  assert.equal(g.f.rows.size,2);assert.equal(g.provider.removed.size,0);assert.equal(g.provider.calls.includes('copy'),false);assert.equal(driver.diagnostic().closed,true);
});
