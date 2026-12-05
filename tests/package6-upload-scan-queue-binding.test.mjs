import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import vm from 'node:vm';
import path from 'node:path';
import {Readable} from 'node:stream';
import {createHash} from 'node:crypto';
import {buildUploadReceiptCandidate} from '../tools/package6-upload-receipt-candidate.mjs';
import {buildUploadScanQueueSource} from '../tools/package6-upload-scan-queue-source.mjs';
const require=createRequire(import.meta.url);
const policy=require('../functions-public-intake/sensitive-vault-policy');
const scan=require('../functions-public-intake/initial-scan-policy');
const {createSensitiveRetentionWriter}=require('../functions-public-intake/sensitive-retention-writer-candidate');
class ScannerTimestamp{
  constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}
  static fromDate(date){const millis=date.getTime(),seconds=Math.floor(millis/1000);return new ScannerTimestamp(seconds,(millis-seconds*1000)*1000000);}
}
// Model native snapshot preservation rather than erasing Timestamp prototypes
// through JSON serialization. This is not a native SDK qualification.
const clone=value=>value instanceof ScannerTimestamp?new ScannerTimestamp(value.seconds,value.nanoseconds)
  :Array.isArray(value)?value.map(clone):value&&typeof value==='object'?Object.fromEntries(Object.entries(value).map(([k,v])=>[k,clone(v)])):value;
function load(bundle){const cache=new Map();function visit(name){if(cache.has(name))return cache.get(name).exports;assert.ok(Object.hasOwn(bundle.files,name),name);
  const module={exports:{}};cache.set(name,module);const local=spec=>{if(['node:crypto','crypto'].includes(spec))return require('node:crypto');assert.ok(spec.startsWith('.'));let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));if(!path.posix.extname(target))target+='.js';return visit(target);};
  vm.runInNewContext('(function(require,module,exports){'+bundle.files[name]+'\n})',{Buffer})(local,module,module.exports);return module.exports;}
  return visit(bundle.manifest.entry);}
function fixture(composed=false){
  const identity={path:'quarantine/newHireIntakes/synthetic-intake/payrollIdUploads/synthetic-grant.pdf',generation:'123',size:9,contentType:'application/pdf',sha256:'a'.repeat(64)};
  const rows={authorization:{state:'quarantined',intakeId:'synthetic-intake',folder:'payrollIdUploads',path:identity.path,name:'synthetic.pdf',objectIdentity:clone(identity)},intake:{},
    vault:{payrollIdFiles:[{path:identity.path,objectIdentity:clone(identity),securityStatus:'quarantined',malwareScanStatus:'pending',downloadable:false}]}};
  let copies=0,writes=0,deletes=0,afterCopy=()=>{},beforeCommit=()=>{},afterCommit=()=>{},transactions=0,mode='enabled',providers=0,wrongApp=false,wrongBucket=false,lostCopyAck=false,copied=false,copyMetadata;
  const ref=name=>({name,async get(){const row=rows[name];return {exists:row!==undefined,data:()=>row===undefined?undefined:clone(row)};},
    async update(value){Object.assign(rows[name],clone(value));writes++;}});
  const key=(name,id)=>name==='publicIntakeUploadAuthorizations'&&id==='synthetic-grant'?'authorization'
    :name==='newHireIntakes'&&id==='synthetic-intake'?'intake':name==='sensitiveIntakeVaults'&&id==='synthetic-intake'?'vault':name+'/'+id;
  const db={collection:name=>({doc:id=>ref(key(name,id))}),
    async runTransaction(fn){beforeCommit();const staged=[];const result=await fn({get:r=>r.get(),set:(r,v)=>staged.push([r,v]),update:(r,v)=>staged.push([r,v]),
      create:(r,v)=>{assert.equal(rows[r.name],undefined);staged.push([r,v]);}});
      for(const [r,v]of staged){Object.assign(rows[r.name]??={},clone(v));writes++;}await afterCommit(++transactions);return result;}};
  const source={getMetadata:async()=>[{generation:identity.generation,size:identity.size,contentType:identity.contentType,metadata:{palSha256:identity.sha256}}],
    async copy(target,options){copies++;if(copied)throw Object.assign(Error('synthetic existing destination'),{code:412});
      copied=true;copyMetadata=clone(options.metadata);await afterCopy();if(lostCopyAck){lostCopyAck=false;throw Object.assign(Error('synthetic lost copy acknowledgement'),{code:503});}},async delete(){deletes++;}};
  const destination={getMetadata:async()=>[{generation:'456',metadata:clone(copyMetadata??{})}],async delete(){deletes++;}};
  const scope={db,FieldValue:{serverTimestamp:()=>({synthetic:true}),delete:()=>({syntheticDelete:true})},
    text:(v,max)=>String(v??'').trim().slice(0,max),normalizeObjectIdentity:policy.normalizeObjectIdentity,sameObjectIdentity:policy.sameObjectIdentity,
    initialScanMetadata:scan.initialScanMetadata,RESCAN_BUCKET:{value:()=>'synthetic-scan'},
    admin:{storage:()=>({bucket:name=>({file:()=>name?destination:source})})},
    requireMatchingSyntheticAuthorization:()=>{throw Error('unexpected synthetic retry');},requireSyntheticRetryTarget:()=>{throw Error('unexpected synthetic retry');},
    vaultRef:()=>ref('vault')};
  const app={options:{projectId:'pal-safety-hub-staging',storageBucket:'synthetic-source'}};
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const options={app,HttpsError,FieldValue:scope.FieldValue,readActivationMode:()=>mode,expectedBucket:'synthetic-source',expectedScanBucket:'synthetic-scan',
    getFirestore:provided=>{providers++;assert.equal(provided,app);return {projectId:app.options.projectId,...db};},
    getStorage:provided=>{providers++;assert.equal(provided,app);return {app:wrongApp?{}:app,bucket:name=>({name:wrongBucket?'wrong-bucket':name,file:()=>name==='synthetic-source'?source:destination})};}};
  const candidate=buildUploadReceiptCandidate().source,start=candidate.indexOf('function recordCollection('),end=candidate.indexOf('function accessState(',start);
  assert.ok(start>=0&&end>start);vm.runInNewContext(candidate.slice(start,end)+'\nglobalThis.queue=queueInitialScan;',scope);
  const api=composed?load(buildUploadScanQueueSource()).createUploadScanQueueCandidate(options):null;
  return {identity,rows,options,api,queue:()=>composed?api.queueInitialScan('synthetic-grant'):scope.queue('synthetic-grant'),afterCopy:fn=>afterCopy=fn,beforeCommit:fn=>beforeCommit=fn,counts:()=>({copies,writes,deletes}),
    mode:value=>mode=value,providerCount:()=>providers,wrongApp:()=>wrongApp=true,wrongBucket:()=>wrongBucket=true,
    loseCopyAck:()=>lostCopyAck=true,changeCopyMetadata:fn=>fn(copyMetadata),copiedObjectCount:()=>copied?1:0,
    afterCommit:fn=>afterCommit=fn,transactionCount:()=>transactions,storagePorts:{source,destination}};
}
test('extracted inactive queue commits one exact pending private identity and preserves other fields',async()=>{
  const f=fixture();f.rows.vault.payrollIdFiles[0].legalHold=true;
  assert.match(await f.queue(),/^initial-scans\/synthetic-grant\//);
  assert.deepEqual(f.counts(),{copies:1,writes:2,deletes:0});
  assert.equal(f.rows.vault.payrollIdFiles[0].legalHold,true);
  assert.equal(f.rows.vault.payrollIdFiles[0].downloadable,false);
  assert.equal(f.rows.authorization.state,'scan-queued');assert.equal(f.rows.authorization.scanObjectGeneration,'456');
});

// Actual local writer and generated queue share synthetic persisted state.
// This models ordering across an awaited copy, NOT native contention/Storage.
function holdPort(f){
  class Timestamp{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}}
  const version=new Timestamp(1700000000,123456789),audits=new Map();let commits=0;
  const vaultPath='sensitiveIntakeVaults/synthetic-intake';
  const db={projectId:'pal-safety-hub-staging',doc:path=>({path}),async runTransaction(callback){
    const staged=[];let writing=false;
    const read=path=>path===vaultPath?f.rows.vault:f.rows[path];
    const result=await callback({async get(ref){assert.equal(writing,false);const data=read(ref.path);return {exists:data!==undefined,data:()=>data,updateTime:version};},
      update(ref,patch,condition){writing=true;assert.equal(ref.path,vaultPath);assert.deepEqual(condition,{lastUpdateTime:version});staged.push(()=>Object.assign(f.rows.vault,patch));},
      create(ref,data){writing=true;assert.equal(f.rows[ref.path],undefined);staged.push(()=>{audits.set(ref.path,data);f.rows[ref.path]=data;});},
      set(ref,data){writing=true;staged.push(()=>{audits.set(ref.path,data);f.rows[ref.path]=data;});}});
    for(const write of staged)write();commits++;return result;
  }};
  const writer=createSensitiveRetentionWriter({db,TimestampType:Timestamp,readActivationMode:()=> 'enabled',readProjectId:()=>db.projectId,
    now:()=>Date.parse('2026-11-03T00:00:00Z'),authorizeInTransaction:async(reader,binding)=>{
      // Explicit synthetic authority port; this does not choose live hold roles.
      await reader.get(db.doc(vaultPath));return {allowed:true,actorUid:binding.actorUid};}});
  return {audits,commits:()=>commits,add:kind=>writer.change({intakeId:'synthetic-intake',operationId:'p6-retention-synthetic01',kind:'add-hold',holdKind:kind,
    objectIdentity:f.identity,expectedVersion:version,purpose:'Synthetic upload hold ordering'},'syntheticActor')};
}

test('composed trusted hold committed during copy survives actual queue metadata transaction with audit intact',async()=>{
  for(const kind of ['legalHold','hrHold']){
    const f=fixture(true),hold=holdPort(f);let result;
    f.afterCopy(async()=>{result=await hold.add(kind);});
    await f.queue();assert.deepEqual(result,{status:'recorded',deletionAuthorized:false});
    const record=f.rows.vault.payrollIdFiles[0];assert.equal(record[kind],true);assert.equal(record.retentionCoordination.phase,'cancelled-by-hold');
    assert.equal(record.scanQueueState,'queued');assert.equal(record.downloadable,false);
    assert.equal(hold.commits(),1);assert.equal(hold.audits.size,2);assert.equal(f.rows.authorization.state,'scan-queued');
    assert.deepEqual(f.counts(),{copies:1,writes:2,deletes:0});
  }
});

test('queue refusal after committed hold preserves hold and audit without scan success or object cleanup',async()=>{
  const f=fixture(true),hold=holdPort(f);
  f.afterCopy(async()=>{await hold.add('legalHold');f.rows.authorization.name='changed.pdf';});
  await assert.rejects(f.queue());const record=f.rows.vault.payrollIdFiles[0];
  assert.equal(record.legalHold,true);assert.equal(record.retentionCoordination.phase,'cancelled-by-hold');
  assert.equal(record.scanQueueState,undefined);assert.equal(f.rows.authorization.state,'quarantined');
  assert.equal(hold.audits.size,2);assert.equal(hold.commits(),1);assert.deepEqual(f.counts(),{copies:1,writes:0,deletes:0});
});
test('record replacement and unsafe state during Storage awaits cannot borrow a prior scan identity',async()=>{
  const mutations=[f=>f.rows.vault.payrollIdFiles[0].objectIdentity.generation='124',f=>f.rows.vault.payrollIdFiles[0].objectIdentity.sha256='b'.repeat(64),
    f=>f.rows.vault.payrollIdFiles[0].malwareScanStatus='clean',f=>f.rows.vault.payrollIdFiles[0].downloadable=true,
    f=>f.rows.vault.payrollIdFiles[0].securityStatus='clean',f=>delete f.rows.vault.payrollIdFiles[0].objectIdentity];
  for(const mutate of mutations){const f=fixture();f.afterCopy(()=>mutate(f));
    await assert.rejects(f.queue(),e=>e.message==='scan-source-changed-before-queue-commit'&&e.palScanQueueStage==='queue-state-write');
    assert.deepEqual(f.counts(),{copies:1,writes:0,deletes:0});assert.equal(f.rows.authorization.state,'quarantined');}
});
test('changed grant mapping identity or state and duplicate private paths deny without transaction writes',async()=>{
  const mutations=[f=>f.rows.authorization.intakeId='different-intake',f=>f.rows.authorization.folder='certUploads',f=>f.rows.authorization.path+='other',
    f=>f.rows.authorization.name='other.pdf',f=>f.rows.authorization.objectIdentity.generation='124',f=>f.rows.authorization.state='scan-clean',
    f=>f.rows.vault.payrollIdFiles.push(clone(f.rows.vault.payrollIdFiles[0]))];
  for(const mutate of mutations){const f=fixture();f.beforeCommit(()=>mutate(f));await assert.rejects(f.queue());
    assert.deepEqual(f.counts(),{copies:1,writes:0,deletes:0});}
});
test('same-app six-file source composition binds distinct explicit buckets and actual queue helper without SDKs',async()=>{
  const bundle=buildUploadScanQueueSource();assert.equal(bundle.manifest.files.length,6);assert.equal(bundle.manifest.executionReady,false);
  assert.doesNotMatch(bundle.files[bundle.manifest.entry],/initializeApp|require\(['"]firebase|process\.env|RESCAN_BUCKET\.value/);
  const f=fixture(true);assert.equal(f.providerCount(),0);await f.queue();assert.equal(f.rows.authorization.state,'scan-queued');assert.deepEqual(f.counts(),{copies:1,writes:2,deletes:0});
  const finalizer=fixture(true);finalizer.mode('disabled');let body=0;
  await assert.rejects(finalizer.api.createFinalizer().finalize({get data(){body++;throw Error('PRIVATE');}}),e=>e.code==='failed-precondition');
  assert.equal(body,0);assert.equal(finalizer.providerCount(),0);
});
test('same-app queue gates reject disabled wrong identity or bucket and stop late post-copy dispatch',async()=>{
  for(const mutate of [f=>f.mode('disabled'),f=>f.options.app.options.projectId='other-project']){const f=fixture(true);mutate(f);await assert.rejects(f.queue());assert.equal(f.providerCount(),0);assert.deepEqual(f.counts(),{copies:0,writes:0,deletes:0});}
  for(const mutate of [f=>f.wrongApp(),f=>f.wrongBucket()]){const f=fixture(true);mutate(f);await assert.rejects(f.queue());assert.deepEqual(f.counts(),{copies:0,writes:0,deletes:0});}
  const late=fixture(true);late.afterCopy(()=>late.mode('disabled'));await assert.rejects(late.queue());assert.deepEqual(late.counts(),{copies:1,writes:0,deletes:0});
  const collision=fixture(true);collision.options.expectedScanBucket=collision.options.expectedBucket;
  assert.throws(()=>load(buildUploadScanQueueSource()).createUploadScanQueueCandidate(collision.options),e=>e.code==='failed-precondition');
});

test('upload bucket literals reject terminal newlines CR and NUL before any provider is constructed',()=>{
  for(const suffix of ['\n','\r','\r\n','\0'])for(const key of ['expectedBucket','expectedScanBucket']){
    const f=fixture(true);f.options[key]+=suffix;
    if(key==='expectedBucket')f.options.app.options.storageBucket=f.options[key];
    assert.throws(()=>load(buildUploadScanQueueSource()).createUploadScanQueueCandidate(f.options),e=>e.code==='failed-precondition');
    assert.equal(f.providerCount(),0);assert.deepEqual(f.counts(),{copies:0,writes:0,deletes:0});
  }
});

test('explicit queue recovery after simulated lost copy acknowledgement binds existing destination without a duplicate object',async()=>{
  const f=fixture(true);f.loseCopyAck();await assert.rejects(f.queue());
  assert.equal(f.copiedObjectCount(),1);assert.deepEqual(f.counts(),{copies:1,writes:0,deletes:0});
  assert.equal(f.rows.authorization.state,'quarantined');
  await f.queue();assert.equal(f.copiedObjectCount(),1);assert.deepEqual(f.counts(),{copies:2,writes:2,deletes:0});
  assert.equal(f.rows.authorization.scanObjectGeneration,'456');assert.equal(f.rows.authorization.state,'scan-queued');
});

test('existing destination with mismatched recovery metadata is preserved without queue success or deletion',async()=>{
  const f=fixture(true);f.loseCopyAck();await assert.rejects(f.queue());
  f.changeCopyMetadata(metadata=>{assert.equal(metadata.palOriginalGeneration,'123');metadata.palOriginalGeneration='124';});
  await assert.rejects(f.queue(),/scan-destination-collision/);
  assert.equal(f.copiedObjectCount(),1);assert.deepEqual(f.counts(),{copies:2,writes:0,deletes:0});
  assert.equal(f.rows.authorization.state,'quarantined');
});

test('inactive callable registration uses existing finalizer caps and same-app queue without construction dispatch',async()=>{
  const f=fixture(true);let registrations=0,caps,handler;
  const api=load(buildUploadScanQueueSource()).createUploadRecoveryCallableCandidate({runtimeOptions:f.options,
    serviceAccount:'synthetic-upload@pal-safety-hub-staging.iam.gserviceaccount.com',onCall:(options,callback)=>{
      registrations++;caps=options;handler=callback;return Object.assign(()=>{}, {run:callback});}});
  assert.deepEqual(Object.keys(api),['finalizePublicIntakeUploadV2']);assert.equal(registrations,1);assert.equal(f.providerCount(),0);
  assert.deepEqual(JSON.parse(JSON.stringify(caps)),{region:'us-central1',cors:true,timeoutSeconds:120,memory:'512MiB',maxInstances:10,
    serviceAccount:'synthetic-upload@pal-safety-hub-staging.iam.gserviceaccount.com'});
  f.mode('disabled');let touched=0;await assert.rejects(handler({get data(){touched++;throw Error('PRIVATE');}}));
  assert.equal(touched,0);assert.equal(f.providerCount(),0);assert.deepEqual(f.counts(),{copies:0,writes:0,deletes:0});
});

test('callable registration refuses wrong deployment identity malformed ports and wrong runtime project before registration',()=>{
  for(const serviceAccount of ['synthetic-upload@other-project.iam.gserviceaccount.com','synthetic-upload@pal-safety-hub-staging.iam.gserviceaccount.com\n','user@example.invalid']){
    const f=fixture(true);let registered=0;
    assert.throws(()=>load(buildUploadScanQueueSource()).createUploadRecoveryCallableCandidate({runtimeOptions:f.options,serviceAccount,onCall:()=>{registered++;}}));
    assert.equal(registered,0);assert.equal(f.providerCount(),0);
  }
  const f=fixture(true);f.options.app.options.projectId='other-project';let registered=0;
  assert.throws(()=>load(buildUploadScanQueueSource()).createUploadRecoveryCallableCandidate({runtimeOptions:f.options,
    serviceAccount:'synthetic-upload@pal-safety-hub-staging.iam.gserviceaccount.com',onCall:()=>{registered++;}}));assert.equal(registered,0);
  let getters=0;const options={onCall(){},serviceAccount:'synthetic-upload@pal-safety-hub-staging.iam.gserviceaccount.com'};
  Object.defineProperty(options,'runtimeOptions',{enumerable:true,get(){getters++;throw Error('PRIVATE');}});
  assert.throws(()=>load(buildUploadScanQueueSource()).createUploadRecoveryCallableCandidate(options));assert.equal(getters,0);
});

function scannerPort(f){
  const state={principal:'synthetic-scanner@example.invalid',enabled:true,checks:0};
  const context={syntheticVerified:true};
  const options={readScannerPrincipal:()=>state.principal,requireScannerContext:value=>{
    state.checks++;if(value!==context||value.syntheticVerified!==true||!state.enabled)throw Error('PRIVATE provider token');return 'synthetic-scanner@example.invalid';},
    now:()=>Date.parse('2026-11-03T00:00:00Z'),Timestamp:ScannerTimestamp};
  const body=result=>({result,authorizationId:'synthetic-grant',intakeId:'synthetic-intake',folder:f.rows.authorization.folder,scanObjectPath:f.rows.authorization.scanObjectPath,
    scanObjectGeneration:'456',sha256:f.identity.sha256,clamVersion:'synthetic-clam',scannedAt:'2026-11-02T23:59:00.000Z',originalIdentity:clone(f.identity)});
  const create=()=>f.api.createScannerProcessor(options);
  return {state,context,options,body,create};
}
const scanAuditRows=f=>Object.entries(f.rows).filter(([path,row])=>path.startsWith('sensitiveVaultAuditEvents/')&&row.action==='scan-result');

function finalizationFlow(){
  const f=fixture(true),bytes=Buffer.from('%PDF-test'),hash=value=>createHash('sha256').update(value).digest('hex');
  const data={intakeId:'synthetic-intake',authorizationId:'synthetic-grant',token:'synthetic-intake-capability',grantToken:'synthetic-upload-capability',notes:'synthetic private identity note',expirationDate:''};
  f.identity.sha256=hash(bytes);f.identity.size=bytes.length;
  const expiry={toMillis:()=>Date.now()+60000};
  f.rows.intake={publicAccess:{tokenHash:hash(data.token),expiresAt:expiry}};f.rows.vault={payrollIdFiles:[]};
  Object.assign(f.rows.authorization,{state:'issued',label:'Social Security Card',size:bytes.length,contentType:'application/pdf',grantTokenHash:hash(data.grantToken),expiresAt:expiry});
  delete f.rows.authorization.objectIdentity;
  let metadata={generation:f.identity.generation,size:bytes.length,contentType:'application/pdf',metadata:{palUploadAuthorization:data.authorizationId,palSecurityStatus:'quarantine'}};
  Object.assign(f.storagePorts.source,{getMetadata:async()=>[clone(metadata)],download:async()=>[bytes],createReadStream:()=>Readable.from([bytes]),
    async setMetadata(update){metadata={...metadata,...clone(update)};}});
  return {f,data,fresh:()=>f.api.createFinalizer()};
}

test('composed ordinary capability finalizer queue and scanner keep identity bytes private and replay without another upload',async()=>{
  const {f,data,fresh}=finalizationFlow();const result=await fresh().finalize({data});
  assert.equal(result.status,'quarantined');assert.equal(result.scanQueueStatus,'queued');assert.equal(f.rows.vault.payrollIdFiles.length,1);
  assert.equal(f.rows.vault.payrollIdNotes,data.notes);assert.equal(f.rows.authorization.finalizationReceipt.objectIdentity.sha256,f.identity.sha256);
  assert.equal(f.rows.intake.payrollIdFiles,undefined);assert.equal(f.rows.intake.payrollIdNotes,undefined);assert.equal(f.rows.intake.payrollIdUploadCount,1);
  const before=f.counts();const replay=await fresh().finalize({data});assert.equal(replay.replayed,true);assert.deepEqual(f.counts(),before);
  const s=scannerPort(f);await s.create().record(s.context,s.body('clean'));
  assert.equal(f.rows.vault.payrollIdFiles[0].malwareScanStatus,'clean');assert.equal(f.rows.vault.payrollIdFiles[0].downloadable,false);
  assert.equal(scanAuditRows(f).length,1);assert.equal(f.copiedObjectCount(),1);assert.equal(f.counts().deletes,0);
});

test('composed lost finalization acknowledgement survives fresh factory confirmation without automatic queue or duplicate record',async()=>{
  const {f,data,fresh}=finalizationFlow();f.afterCommit(number=>{if(number===1)throw Error('PRIVATE synthetic lost acknowledgement');});
  await assert.rejects(fresh().finalize({data}),e=>e.code==='unavailable'&&!e.message.includes('PRIVATE'));
  assert.equal(f.rows.vault.payrollIdFiles.length,1);assert.ok(f.rows.authorization.finalizationReceipt);assert.equal(f.rows.authorization.state,'quarantined');assert.equal(f.counts().copies,0);
  f.afterCommit(()=>{});const before=f.counts();const result=await fresh().finalize({data});assert.equal(result.replayed,true);assert.deepEqual(f.counts(),before);
  // Explicit trusted-server queue recovery is separate from public receipt replay.
  await f.queue();const s=scannerPort(f);await s.create().record(s.context,s.body('clean'));
  assert.equal(f.rows.vault.payrollIdFiles.length,1);assert.equal(f.copiedObjectCount(),1);assert.equal(scanAuditRows(f).length,1);assert.equal(f.counts().deletes,0);
});

test('composed revoked capability cannot confirm an existing upload receipt or cause scan resend',async()=>{
  const {f,data,fresh}=finalizationFlow();await fresh().finalize({data});f.rows.intake.publicAccess.revokedAt='synthetic-revoked';const before=f.counts();
  await assert.rejects(fresh().finalize({data}),e=>e.code==='permission-denied');assert.deepEqual(f.counts(),before);
  assert.equal(f.rows.vault.payrollIdFiles.length,1);assert.ok(f.rows.authorization.finalizationReceipt);assert.equal(f.counts().deletes,0);
});

test('composed lost scan-copy acknowledgement stays locked and requires explicit queue recovery without duplicate objects',async()=>{
  const {f,data,fresh}=finalizationFlow();f.loseCopyAck();const result=await fresh().finalize({data});
  assert.equal(result.status,'quarantined');assert.equal(result.scanQueueStatus,'retrying');assert.equal(f.rows.authorization.state,'scan-queue-failed');
  assert.equal(f.rows.vault.payrollIdFiles.length,1);assert.equal(f.rows.vault.payrollIdFiles[0].downloadable,false);assert.equal(f.copiedObjectCount(),1);
  const before=f.counts();assert.equal((await fresh().finalize({data})).replayed,true);assert.deepEqual(f.counts(),before);
  await f.queue();const s=scannerPort(f);await s.create().record(s.context,s.body('clean'));
  assert.equal(f.copiedObjectCount(),1);assert.equal(f.rows.vault.payrollIdFiles.length,1);assert.equal(scanAuditRows(f).length,1);assert.equal(f.counts().deletes,0);
});

test('composed full upload retains a concurrently audited hold through scan finalization without release',async()=>{
  const {f,data,fresh}=finalizationFlow();let hold;
  f.afterCopy(async()=>{hold=holdPort(f);await hold.add('hrHold');});await fresh().finalize({data});
  const s=scannerPort(f);await s.create().record(s.context,s.body('clean'));
  const record=f.rows.vault.payrollIdFiles[0];assert.equal(record.hrHold,true);assert.equal(record.retentionCoordination.phase,'cancelled-by-hold');
  assert.equal(record.malwareScanStatus,'clean');assert.equal(record.downloadable,false);assert.equal(hold.commits(),1);assert.equal(scanAuditRows(f).length,1);assert.equal(f.counts().deletes,0);
});

test('first upload response rechecks capability and grant after queued Storage work without undoing the private commit',async()=>{
  for(const mutate of [f=>f.rows.intake.publicAccess.revokedAt='synthetic-revoked',f=>f.rows.authorization.expiresAt={toMillis:()=>0},
    f=>f.rows.authorization.grantTokenHash='b'.repeat(64)]){
    const {f,data,fresh}=finalizationFlow();f.afterCopy(()=>mutate(f));
    await assert.rejects(fresh().finalize({data}),e=>e.code==='permission-denied');
    assert.equal(f.rows.vault.payrollIdFiles.length,1);assert.ok(f.rows.authorization.finalizationReceipt);assert.equal(f.rows.vault.payrollIdFiles[0].downloadable,false);
    assert.equal(f.copiedObjectCount(),1);assert.equal(f.counts().deletes,0);
  }
});

test('scanner audit confirmation rejects missing forged and nanosecond-changed timestamps while preserving committed evidence',async()=>{
  for(const mutate of [row=>delete row.occurredAtTimestamp,row=>row.occurredAtTimestamp={...row.occurredAtTimestamp},
    row=>row.occurredAtTimestamp.nanoseconds++,row=>row.occurredAtTimestamp.seconds++]){
    const f=fixture(true);await f.queue();const s=scannerPort(f);await s.create().record(s.context,s.body('clean'));
    const [,event]=scanAuditRows(f)[0];assert.ok(event.occurredAtTimestamp instanceof ScannerTimestamp);mutate(event);const before=f.counts();
    await assert.rejects(s.create().record(s.context,s.body('clean')),e=>e.code==='unavailable');assert.deepEqual(f.counts(),before);
    assert.equal(f.rows.vault.payrollIdFiles[0].downloadable,false);assert.equal(scanAuditRows(f).length,1);
  }
});

test('invalid timestamp factory cannot mint an audit receipt or scanner success',async()=>{
  const f=fixture(true);await f.queue();const s=scannerPort(f);
  class WrongTimestamp{static fromDate(){return {seconds:0,nanoseconds:0};}}
  s.options.Timestamp=WrongTimestamp;await assert.rejects(s.create().record(s.context,s.body('clean')),e=>e.code==='unavailable');
  assert.equal(scanAuditRows(f).length,0);assert.equal(f.rows.authorization.scanResultAuditCompleted,undefined);
  assert.equal(f.rows.authorization.state,'scan-result-recording');assert.equal(f.rows.vault.payrollIdFiles[0].downloadable,false);assert.equal(f.counts().deletes,0);
});

test('scanner composition executes actual local audit/finalization source and preserves holds for clean or manual review',async()=>{
  for(const result of ['clean','infected']){
    const f=fixture(true);await f.queue();const s=scannerPort(f),start=f.transactionCount(),hold=holdPort(f);
    f.afterCommit(async number=>{if(number===start+1)await hold.add('legalHold');});
    const outcome=await s.create().record(s.context,s.body(result));
    assert.equal(outcome.status,result==='clean'?'clean':'manual-review');
    const row=f.rows.vault.payrollIdFiles[0];assert.equal(row.legalHold,true);assert.equal(row.retentionCoordination.phase,'cancelled-by-hold');
    assert.equal(row.downloadable,false);assert.equal(row.scanQueueState,'complete');assert.equal(scanAuditRows(f).length,1);
    assert.equal(f.rows.authorization.scanResultAuditCompleted,true);assert.equal(scanAuditRows(f)[0][1].actorUid,s.state.principal);
    const holdEvent=Object.entries(f.rows).find(([path,row])=>path.startsWith('sensitiveVaultAuditEvents/')&&row.action==='manual-review')[1];
    assert.equal(scanAuditRows(f)[0][1].previousHash,holdEvent.eventHash);
    assert.equal(f.rows['sensitiveVaultAuditState/head'].eventHash,scanAuditRows(f)[0][1].eventHash);
    const before=f.counts();const duplicate=await s.create().record(s.context,s.body(result));
    assert.equal(duplicate.status,'duplicate');assert.deepEqual(f.counts(),before);assert.equal(scanAuditRows(f).length,1);
  }
});

test('interrupted scanner audit acknowledgement preserves staged state and explicit recovery does not duplicate audit or object',async()=>{
  const f=fixture(true);await f.queue();const s=scannerPort(f),start=f.transactionCount();
  f.afterCommit(number=>{if(number===start+2)throw Error('PRIVATE lost audit acknowledgement');});
  await assert.rejects(s.create().record(s.context,s.body('clean')),e=>e.code==='unavailable'&&!e.message.includes('PRIVATE'));
  assert.equal(f.rows.authorization.state,'scan-result-recording');assert.equal(f.rows.authorization.scanResultAuditCompleted,true);
  assert.equal(f.rows.vault.payrollIdFiles[0].downloadable,false);assert.equal(scanAuditRows(f).length,1);assert.equal(f.copiedObjectCount(),1);
  f.afterCommit(()=>{});const result=await s.create().record(s.context,s.body('clean'));
  assert.equal(result.status,'clean');assert.equal(scanAuditRows(f).length,1);assert.equal(f.copiedObjectCount(),1);assert.equal(f.counts().deletes,0);
});

test('scanner context missing revoked or changed cannot read an initial body or finish stale staged work',async()=>{
  const initial=fixture(true),s=scannerPort(initial);s.state.enabled=false;let bodyReads=0;
  await assert.rejects(s.create().record(s.context,{get result(){bodyReads++;throw Error('PRIVATE');}}),e=>e.code==='permission-denied'&&!e.message.includes('PRIVATE'));
  assert.equal(bodyReads,0);assert.equal(initial.providerCount(),0);
  for(const mutate of [s=>s.state.enabled=false,s=>s.state.principal='different-scanner@example.invalid']){
    const f=fixture(true);await f.queue();const s=scannerPort(f),start=f.transactionCount();f.afterCommit(number=>{if(number===start+1)mutate(s);});
    await assert.rejects(s.create().record(s.context,s.body('clean')));
    assert.equal(f.rows.authorization.state,'scan-result-recording');assert.equal(f.rows.vault.payrollIdFiles[0].downloadable,false);assert.equal(scanAuditRows(f).length,0);
  }
});

test('scanner processor refuses unknown retention or changed grant identity without a new audit or scan finalization',async()=>{
  for(const mutate of [f=>f.rows.vault.payrollIdFiles[0].retentionState='deleting',f=>f.rows.authorization.objectIdentity.generation='124']){
    const f=fixture(true);await f.queue();const s=scannerPort(f);mutate(f);const before=f.counts();
    await assert.rejects(s.create().record(s.context,s.body('clean')));
    assert.deepEqual(f.counts(),before);assert.equal(scanAuditRows(f).length,0);assert.equal(f.rows.authorization.state,'scan-queued');
  }
});

test('terminal scanner replay rejects missing audit mapping drift and duplicate private paths instead of reporting confirmation',async()=>{
  for(const mutate of [f=>delete f.rows.authorization.scanResultAuditCompleted,f=>f.rows.authorization.intakeId='other',f=>f.rows.authorization.folder='certUploads',
    f=>f.rows.vault.payrollIdFiles.push(clone(f.rows.vault.payrollIdFiles[0]))]){
    const f=fixture(true);await f.queue();const s=scannerPort(f);await s.create().record(s.context,s.body('clean'));mutate(f);const before=f.counts();
    await assert.rejects(s.create().record(s.context,s.body('clean')));assert.deepEqual(f.counts(),before);assert.equal(scanAuditRows(f).length,1);
  }
});

test('scanner confirmation validates the referenced canonical audit rather than trusting a completed boolean',async()=>{
  for(const mutate of [(f,path)=>delete f.rows[path],f=>delete f.rows['sensitiveVaultAuditState/head'],(f,path)=>f.rows[path].eventHash='b'.repeat(64),
    (f,path)=>f.rows[path].actorUid='different-scanner',(f,path)=>f.rows[path].reason='changed evidence']){
    const f=fixture(true);await f.queue();const s=scannerPort(f);await s.create().record(s.context,s.body('clean'));
    const path=scanAuditRows(f)[0][0];mutate(f,path);const before=f.counts();
    await assert.rejects(s.create().record(s.context,s.body('clean')),e=>e.code==='unavailable');
    assert.deepEqual(f.counts(),before);assert.equal(f.rows.vault.payrollIdFiles[0].downloadable,false);
  }
});

test('changed scan evidence after lost audit acknowledgement cannot borrow the old canonical event',async()=>{
  const f=fixture(true);await f.queue();const s=scannerPort(f),start=f.transactionCount();
  f.afterCommit(number=>{if(number===start+2)throw Error('synthetic lost acknowledgement');});
  await assert.rejects(s.create().record(s.context,s.body('clean')));f.afterCommit(()=>{});
  const body=s.body('clean');body.clamVersion='different-clam';await assert.rejects(s.create().record(s.context,body));
  assert.equal(scanAuditRows(f).length,1);assert.equal(f.rows.authorization.state,'scan-result-recording');
  assert.equal(f.rows.vault.payrollIdFiles[0].malwareScanStatus,'pending');assert.equal(f.rows.vault.payrollIdFiles[0].downloadable,false);
});

test('same scanner composition preserves the supported certification branch without moving records into payroll',async()=>{
  const f=fixture(true);f.identity.path=f.identity.path.replace('/payrollIdUploads/','/certUploads/');
  Object.assign(f.rows.authorization,{folder:'certUploads',path:f.identity.path,objectIdentity:clone(f.identity)});
  f.rows.intake.certFiles=[{...f.rows.vault.payrollIdFiles[0],path:f.identity.path,objectIdentity:clone(f.identity)}];f.rows.vault.payrollIdFiles=[];
  await f.queue();const s=scannerPort(f);await s.create().record(s.context,s.body('clean'));
  assert.equal(f.rows.intake.certFiles[0].malwareScanStatus,'clean');assert.equal(f.rows.intake.certFiles[0].downloadable,false);
  assert.equal(f.rows.vault.payrollIdFiles.length,0);assert.equal(scanAuditRows(f).length,1);
});

test('scanner requires a trusted synchronous context port and disabled mode never parses a body or resolves providers',async()=>{
  for(const mutate of [s=>s.options.requireScannerContext=undefined,s=>s.options.Timestamp=undefined]){
    const f=fixture(true),s=scannerPort(f);mutate(s);assert.throws(()=>s.create());assert.equal(f.providerCount(),0);
  }
  const f=fixture(true),s=scannerPort(f);s.options.requireScannerContext=()=>Promise.resolve(s.state.principal);let reads=0;
  await assert.rejects(s.create().record(s.context,{get result(){reads++;throw Error('PRIVATE');}}));assert.equal(reads,0);assert.equal(f.providerCount(),0);
  const disabled=fixture(true),d=scannerPort(disabled);disabled.mode('disabled');
  await assert.rejects(d.create().record(d.context,{get result(){reads++;throw Error('PRIVATE');}}));assert.equal(reads,0);assert.equal(disabled.providerCount(),0);assert.equal(d.state.checks,0);
  for(const mutate of [s=>s.options.requireScannerContext=()=>s.state.principal+'\n',s=>s.state.principal+=' ',s=>s.options.requireScannerContext=()=>s.state.principal+'\0']){
    const f=fixture(true),s=scannerPort(f);mutate(s);let parsed=0;
    await assert.rejects(s.create().record(s.context,{get result(){parsed++;throw Error('PRIVATE');}}));assert.equal(parsed,0);assert.equal(f.providerCount(),0);
  }
});

test('post-commit context revocation returns unconfirmed while preserving the committed event for explicit authorized readback',async()=>{
  const f=fixture(true);await f.queue();const s=scannerPort(f),start=f.transactionCount();
  f.afterCommit(number=>{if(number===start+3)s.state.enabled=false;});
  await assert.rejects(s.create().record(s.context,s.body('clean')),e=>e.code==='permission-denied');
  assert.equal(f.rows.authorization.state,'scan-clean');assert.equal(scanAuditRows(f).length,1);assert.equal(f.rows.vault.payrollIdFiles[0].downloadable,false);
  const before=f.counts();f.afterCommit(()=>{});s.state.enabled=true;
  const result=await s.create().record(s.context,s.body('clean'));assert.equal(result.status,'duplicate');
  assert.deepEqual(f.counts(),before);assert.equal(scanAuditRows(f).length,1);
});

test('malformed existing audit head cannot silently start a new scanner chain or report clean',async()=>{
  for(const head of [{version:1,eventHash:'bad'},{version:2,eventHash:'a'.repeat(64)},{version:1,eventHash:'a'.repeat(64)+'\n'}]){
    const f=fixture(true);await f.queue();f.rows['sensitiveVaultAuditState/head']=clone(head);const s=scannerPort(f);
    await assert.rejects(s.create().record(s.context,s.body('clean')));
    assert.equal(scanAuditRows(f).length,0);assert.equal(f.rows.authorization.state,'scan-result-recording');
    assert.equal(f.rows.vault.payrollIdFiles[0].downloadable,false);assert.deepEqual(f.rows['sensitiveVaultAuditState/head'],head);
  }
});
