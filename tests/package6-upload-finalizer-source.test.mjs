import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {Readable} from 'node:stream';
import vm from 'node:vm';
import {buildUploadFinalizerSource} from '../tools/package6-upload-finalizer-source.mjs';
const require=createRequire(import.meta.url),hash=value=>createHash('sha256').update(value).digest('hex');
function copy(value){if(Array.isArray(value))return value.map(copy);if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,copy(v)]));return value;}
function fixture(){
  let mode='enabled',project='pal-safety-hub-staging',reads=0,writes=0,storage=0,queued=0,deletes=0,interrupt=false,disableAfterCommit=false,clock=Date.now(),onRead=()=>{};
  class ClockDate extends Date{constructor(...args){super(...(args.length?args:[clock]));}static now(){return clock;}}
  const expires=clock+60000;
  const data={intakeId:'synthetic-intake',authorizationId:'synthetic-grant',token:'synthetic-intake-secret',grantToken:'synthetic-grant-secret',notes:'synthetic private note',expirationDate:''};
  const path='quarantine/newHireIntakes/'+data.intakeId+'/payrollIdUploads/'+data.authorizationId+'.pdf',bytes=Buffer.from('%PDF-test');
  const rows={intake:{publicAccess:{tokenHash:hash(data.token),expiresAt:{toMillis:()=>expires+60000}}},
    grant:{intakeId:data.intakeId,folder:'payrollIdUploads',path,name:'synthetic.pdf',label:'Social Security Card',size:bytes.length,contentType:'application/pdf',state:'issued',grantTokenHash:hash(data.grantToken),expiresAt:{toMillis:()=>expires}},vault:{payrollIdFiles:[]}};
  const ref=name=>({name,async get(){reads++;onRead(name);return {exists:true,data:()=>copy(rows[name])};},async update(value){writes++;Object.assign(rows[name],copy(value));}});
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const module={exports:{}};
  vm.runInNewContext(buildUploadFinalizerSource().source,{module,exports:module.exports,Buffer,Date:ClockDate,require:spec=>{
    if(spec==='node:crypto')return require(spec);if(['./sensitive-vault-policy','./public-upload-receipt-candidate'].includes(spec))return require('../functions-public-intake/'+spec.slice(2));throw Error('Unexpected external import');
  }});
  const handler=module.exports.createUploadFinalizerCandidate({HttpsError,FieldValue:{serverTimestamp:()=>({synthetic:true})},readProjectId:()=>project,readActivationMode:()=>mode,
    db:{collection:name=>({doc:()=>ref(name==='newHireIntakes'?'intake':name==='sensitiveIntakeVaults'?'vault':'grant')}),async runTransaction(fn){
      const staged=[];const result=await fn({get:ref=>ref.get(),set:(ref,value)=>staged.push([ref.name,value]),update:(ref,value)=>staged.push([ref.name,value])});
      if(interrupt)throw Error('PRIVATE interrupted before commit');
      for(const [name,value]of staged){writes++;Object.assign(rows[name],copy(value));}if(disableAfterCommit)mode='disabled';return result;
    }},bucket:{file(){storage++;return {async getMetadata(){return [{size:bytes.length,contentType:'application/pdf',generation:'123',metadata:{palUploadAuthorization:data.authorizationId,palSecurityStatus:'quarantine'}}];},async download(){return [bytes];},createReadStream:()=>Readable.from([bytes]),async setMetadata(){},async delete(){deletes++;}};}},
    async queueInitialScan(){queued++;rows.grant.state='scan-queued';},async updateInitialScanRecord(){throw Error('Unexpected queue recovery');}});
  return {data,rows,handler,counts:()=>({reads,writes,storage,queued,deletes}),mode:v=>mode=v,project:v=>project=v,interrupt:v=>interrupt=v,disableAfterCommit:v=>disableAfterCommit=v,onRead:fn=>onRead=fn,expireGrant:()=>clock=expires};
}
test('isolated source is only a three-file injected handler closure, not broad entry or SDK initialization',()=>{
  const c=buildUploadFinalizerSource();assert.equal(c.manifest.files.length,3);assert.equal(c.manifest.executionReady,false);
  assert.doesNotMatch(c.source,/initializeApp|onCall\(|onSchedule\(|console\.|firebase-admin|process\.env/);
  for(const row of c.manifest.files)assert.equal(hash(c.files[row.path]),row.sha256);
  assert.throws(()=>buildUploadFinalizerSource(()=> 'changed'),/SOURCE_DRIFT/);
});
test('disabled and wrong-project handlers refuse before reading request or touching injected backend',async()=>{
  for(const configure of [f=>f.mode('disabled'),f=>f.project('other-project')]){const f=fixture();configure(f);let touched=0;
    await assert.rejects(f.handler.finalize({get data(){touched++;throw Error('PRIVATE body');}}),e=>e.code==='failed-precondition');
    assert.equal(touched,0);assert.deepEqual(f.counts(),{reads:0,writes:0,storage:0,queued:0,deletes:0});}
});
test('actual isolated capability and grant checks reject revoked expired and wrong secrets without Storage',async()=>{
  for(const configure of [f=>f.rows.intake.publicAccess.revokedAt='synthetic',f=>f.rows.grant.expiresAt={toMillis:()=>0},f=>f.data.grantToken='wrong',f=>f.data.token='wrong']){
    const f=fixture();configure(f);await assert.rejects(f.handler.finalize({data:f.data}));assert.equal(f.counts().writes,0);assert.equal(f.counts().storage,0);}
});
test('isolated first commit and explicit lost-ack confirmation preserve one private record with no replay writes or Storage',async()=>{
  const f=fixture(),first=await f.handler.finalize({data:f.data});assert.equal(first.status,'quarantined');
  // Synthetic transport loses the first reply; retained rows model a fresh call.
  const before=f.counts(),replay=await f.handler.finalize({data:f.data});
  assert.equal(replay.replayed,true);assert.equal(f.rows.vault.payrollIdFiles.length,1);assert.equal(f.rows.intake.payrollIdFiles,undefined);assert.equal(f.rows.intake.payrollIdNotes,undefined);
  for(const key of ['writes','storage','queued','deletes'])assert.equal(f.counts()[key],before[key]);
  await assert.rejects(f.handler.finalize({data:{...f.data,notes:'changed'}}));assert.equal(f.counts().writes,before.writes);
});
test('interrupted transaction cannot claim success and a post-commit disabled response stays explicitly unconfirmed',async()=>{
  const before=fixture();before.interrupt(true);await assert.rejects(before.handler.finalize({data:before.data}),e=>e.code==='unavailable'&&!e.message.includes('PRIVATE'));
  assert.equal(before.rows.vault.payrollIdFiles.length,0);assert.equal(before.counts().writes,0);
  const after=fixture();after.disableAfterCommit(true);await assert.rejects(after.handler.finalize({data:after.data}),e=>e.code==='failed-precondition');
  assert.equal(after.rows.vault.payrollIdFiles.length,1);const writes=after.counts().writes;
  after.disableAfterCommit(false);after.mode('enabled');const replay=await after.handler.finalize({data:after.data});assert.equal(replay.replayed,true);assert.equal(after.counts().writes,writes);
});

test('grant expiring during the last capability read cannot return replay confirmation',async()=>{
  const f=fixture();await f.handler.finalize({data:f.data});const before=f.counts();let intakeReads=0;
  f.onRead(name=>{if(name==='intake'&&++intakeReads===2)f.expireGrant();});
  await assert.rejects(f.handler.finalize({data:f.data}),e=>e.code==='permission-denied');
  for(const key of ['writes','storage','queued','deletes'])assert.equal(f.counts()[key],before[key]);
  assert.equal(f.rows.vault.payrollIdFiles.length,1);assert.ok(f.rows.grant.finalizationReceipt);
});

test('fresh issued grant cannot replace same-path held or unheld records and unrelated records retain coordination',async()=>{
  for(const held of [false,true]){const f=fixture(),old={path:f.rows.grant.path,legalHold:held,hrHold:held,retentionCoordination:{revision:7,state:'held'},objectIdentity:{generation:'older'},notes:'synthetic prior record'};
    f.rows.vault.payrollIdFiles=[old];const before=JSON.stringify(f.rows.vault);
    await assert.rejects(f.handler.finalize({data:f.data}),e=>e.code==='failed-precondition');
    assert.equal(JSON.stringify(f.rows.vault),before);assert.equal(f.rows.grant.state,'issued');assert.equal(f.rows.grant.finalizationReceipt,undefined);
    assert.equal(f.counts().writes,0);assert.equal(f.counts().queued,0);assert.equal(f.counts().deletes,0);
  }
  const f=fixture(),unrelated={path:'quarantine/newHireIntakes/synthetic-intake/payrollIdUploads/older-grant.pdf',legalHold:true,retentionCoordination:{revision:9,state:'held'}};
  f.rows.vault.payrollIdFiles=[unrelated];await f.handler.finalize({data:f.data});assert.equal(f.rows.vault.payrollIdFiles.length,2);
  assert.deepEqual(f.rows.vault.payrollIdFiles[0],unrelated);assert.equal(f.rows.vault.payrollIdFiles[1].path,f.rows.grant.path);
  const malformed=fixture();malformed.rows.vault.payrollIdFiles={unexpected:'preserve'};
  await assert.rejects(malformed.handler.finalize({data:malformed.data}),e=>e.code==='failed-precondition');
  assert.equal(malformed.counts().writes,0);assert.deepEqual(malformed.rows.vault.payrollIdFiles,{unexpected:'preserve'});
});
