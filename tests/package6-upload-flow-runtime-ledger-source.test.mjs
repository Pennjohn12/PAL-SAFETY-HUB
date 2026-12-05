import test from 'node:test';
import assert from 'node:assert/strict';
import {isDeepStrictEqual} from 'node:util';
import {buildUploadFlowLedgerSource} from '../tools/package6-upload-flow-runtime-ledger-source.mjs';
import {prepareUploadFlowRuntimePlan,createUploadFlowQualificationJournal,validateUploadFlowWritePaths,uploadFlowDocumentPaths,planUploadFlowExpectedRecord} from '../tools/package6-upload-flow-runtime-plan.mjs';
import {withPayrollWitness,safePayrollErrorCode,safePayrollErrorFrame} from './security-emulator/package6-payroll-commit-witness.mjs';
import {cleanupOwnedManifest} from './rules-affected-keys-fixture-ownership.mjs';
import {Readable} from 'node:stream';
import {buildUploadScanQueueSource} from '../tools/package6-upload-scan-queue-source.mjs';
import {loadUploadProviderQualificationSource} from '../tools/package6-upload-provider-qualifier.mjs';
import {loadUploadFlowFixtureSource} from './helpers/package6-upload-flow-fixture.mjs';
import {bindUploadFlowOwnedFileRequests} from '../tools/package6-upload-flow-runtime-owned-file-binding.mjs';
class Stamp{
  constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}
  static fromDate(date){const millis=date.getTime(),seconds=Math.floor(millis/1000);return new Stamp(seconds,(millis-seconds*1000)*1000000);}
  toMillis(){return this.seconds*1000+Math.floor(this.nanoseconds/1000000);}
}
const SERVER=Object.freeze({op:'time'}),DELETE=Object.freeze({op:'delete'});
const copy=value=>value instanceof Stamp?new Stamp(value.seconds,value.nanoseconds):Array.isArray(value)?value.map(copy):value&&typeof value==='object'?Object.fromEntries(Object.entries(value).map(([key,item])=>[key,copy(item)])):value;
function fixture({journalAppend=()=>true}={}){
  const built=buildUploadFlowLedgerSource();
  // Evaluate ONLY generated ledger with synthetic ports; no SDK/transport/host.
  const source=built.source.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,'');
  const create=new Function('assert','isDeepStrictEqual','cleanupOwnedManifest','withPayrollWitness','safePayrollErrorCode','safePayrollErrorFrame','validateUploadFlowWritePaths','uploadFlowDocumentPaths','planUploadFlowExpectedRecord',source+'\nreturn createUploadFlowRuntimeLedger;')
    (assert,isDeepStrictEqual,cleanupOwnedManifest,withPayrollWitness,safePayrollErrorCode,safePayrollErrorFrame,validateUploadFlowWritePaths,uploadFlowDocumentPaths,planUploadFlowExpectedRecord);
  const plan=prepareUploadFlowRuntimePlan({owner:'p6upload-'+'b'.repeat(32),nowMillis:Date.now(),Timestamp:Stamp});
  const journalLines=[],journal=createUploadFlowQualificationJournal(plan,{create:line=>{journalLines.push(line);return true;},append:line=>{journalLines.push(line);return journalAppend(line);}});
  const rows=new Map(),versions=new Map(),dispatched=[];let receipt=null,revision=0,changeReceipt=null,beforeRead=null,cancelFail=false;
  const apply=staged=>{
    const time=new Stamp(1000,++revision*1000000),version=new Stamp(1000,revision*1000000+123000),writes=[];
    for(const {kind,path,value,options}of staged){
      if(kind==='create')assert.ok(!rows.has(path));if(kind==='update')assert.ok(rows.has(path));
      const previous=rows.get(path),transforms=[];
      const resolve=(item,field)=>{
        if(item===SERVER){transforms.push({field,kind:'serverTime',value:copy(time)});return copy(time);}
        if(item instanceof Stamp)return copy(item);
        if(Array.isArray(item))return item.map((v,i)=>resolve(v,field+'.'+i));
        if(item&&typeof item==='object')return Object.fromEntries(Object.entries(item).map(([k,v])=>[k,resolve(v,field?field+'.'+k:k)]));
        return item;
      };
      const next=kind==='update'||options?.merge?copy(previous??{}):{};
      for(const [key,item]of Object.entries(value)){if(item===DELETE)delete next[key];else next[key]=resolve(item,key);}
      rows.set(path,next);versions.set(path,copy(version));dispatched.push({kind,path,options});
      writes.push({path,updateTime:copy(version),transforms});
    }
    receipt=staged.length?{commitTime:copy(version),writes}:null;
    if(changeReceipt)receipt=changeReceipt(copy(receipt));
  };
  const doc=path=>({path,id:path.split('/').at(-1),get:async()=>{if(beforeRead)beforeRead(path);return {exists:rows.has(path),data:()=>copy(rows.get(path)),updateTime:copy(versions.get(path))};},
    update:async value=>{apply([{kind:'update',path,value}]);return {writeResult:'native-result'};},
    set:async value=>{apply([{kind:'set',path,value}]);},
    delete:async()=>assert.fail('No cleanup is executed by these source/model checks')});
  const db={projectId:plan.project,doc,getAll:async(...refs)=>Promise.all(refs.map(ref=>ref.get())),
    batch:()=>{const staged=[];return {create:(ref,value)=>staged.push({kind:'create',path:ref.path,value}),commit:async()=>{apply(staged);}};},
    runTransaction:async callback=>{
      const staged=[],transaction={get:ref=>ref.get()};
      for(const kind of ['create','set','update'])transaction[kind]=(ref,value,options)=>{staged.push({kind,path:ref.path,value,options});};
      const result=await callback(transaction);apply(staged);return result;
    }};
  const witness={begin:()=>{receipt=null;},take:()=>copy(receipt),cancel:()=>{if(cancelFail)throw Error('private witness error');receipt=null;}};
  const ledger=create({plan,db,witness,isDelete:value=>value===DELETE,isServerTimestamp:value=>value===SERVER,isIncrement:()=>false,
    isTimestamp:value=>value instanceof Stamp,readTimestamp:value=>({seconds:value.seconds,nanoseconds:value.nanoseconds}),earliestMillis:900000,journal});
  return {built,ledger,plan,rows,versions,dispatched,journalLines,receipt:fn=>changeReceipt=fn,read:fn=>beforeRead=fn,cancelFail:()=>cancelFail=true};
}
const AUDIT='sensitiveVaultAuditEvents/11111111-1111-1111-1111-111111111111';
const UNUSED='sensitiveVaultAuditEvents/22222222-2222-2222-2222-222222222222';

test('derived ledger pins its template and keeps all native/cleanup readiness false',()=>{
  const built=buildUploadFlowLedgerSource();assert.equal(built.manifest.nativeQualified,false);assert.equal(built.manifest.executionReady,false);assert.equal(built.manifest.cleanupReady,false);
  assert.throws(()=>buildUploadFlowLedgerSource(()=>Buffer.from('changed source')),/P6_UPLOAD_LEDGER_SOURCE_DENIED/);
});

test('uninitialized or failed-seed fixture cannot dispatch writes or silently retry seed',async()=>{
  const f=fixture(),ref=f.ledger.capture.doc(f.plan.fixedPaths[0]);
  await assert.rejects(f.ledger.capture.runTransaction(async tx=>tx.set(ref,{state:'wrong'})));
  await assert.rejects(ref.update({state:'wrong'}));await assert.rejects(async()=>ref.get());assert.equal(f.dispatched.length,0);
  f.rows.set(f.plan.fixedPaths[2],{unowned:'must remain'});
  await assert.rejects(f.ledger.seed());assert.equal(f.dispatched.length,0);
  f.rows.delete(f.plan.fixedPaths[2]); // synthetic memory only, not runtime cleanup
  await assert.rejects(f.ledger.seed());await assert.rejects(f.ledger.validate());assert.equal(f.dispatched.length,0);
});

test('seed, top-level merge and direct update preserve private fields and remove only intended sentinel field',async()=>{
  const f=fixture();await f.ledger.seed();const path=f.plan.fixedPaths[2],ref=f.ledger.capture.doc(path);
  const result={status:'exact-native-callback'};
  assert.equal(await f.ledger.capture.runTransaction(async tx=>{tx.set(ref,{notes:'private synthetic note',scanPreparationError:'fixed',createdAt:SERVER});return result;}),result);
  await f.ledger.capture.runTransaction(async tx=>tx.set(ref,{state:'quarantine',queuedAt:SERVER},{merge:true}));
  assert.equal(f.rows.get(path).notes,'private synthetic note');assert.equal(f.dispatched.at(-1).options.merge,true);
  const direct=await ref.update({scanPreparationError:DELETE,queuedAt:SERVER});assert.deepEqual(direct,{writeResult:'native-result'});
  assert.equal(Object.hasOwn(f.rows.get(path),'scanPreparationError'),false);assert.equal(f.rows.get(path).notes,'private synthetic note');
  await f.ledger.validate();assert.equal(f.ledger.writes(),5);
});

test('unused replay UUIDs never consume journal capacity or grant ownership; writes admit exactly one before dispatch',async()=>{
  const f=fixture();await f.ledger.seed();const unused=f.ledger.capture.doc(UNUSED),event=f.ledger.capture.doc(AUDIT);
  assert.equal(f.ledger.paths().length,4);assert.equal(f.journalLines.length,1);
  await assert.rejects(async()=>unused.get());
  const reply={status:'audit'};assert.equal(await f.ledger.capture.runTransaction(async tx=>{tx.create(event,{event:'synthetic',at:SERVER});return reply;}),reply);
  assert.equal(f.journalLines.length,2);assert.equal(f.ledger.paths().length,5);assert.ok(!f.ledger.paths().includes(UNUSED));
  const count=f.ledger.writes(),sent=f.dispatched.length;
  const replay={status:'replay'};assert.equal(await f.ledger.capture.runTransaction(async()=>{f.ledger.capture.doc(UNUSED);return replay;}),replay);
  assert.equal(f.ledger.writes(),count);assert.equal(f.dispatched.length,sent);assert.equal(f.journalLines.length,2);await f.ledger.validate();
  await assert.rejects(f.ledger.capture.runTransaction(async tx=>tx.create(unused,{event:'other'})));assert.equal(f.dispatched.length,sent);
});

test('journal uncertainty, forged references, unsupported masks and repeated writes deny before dispatch',async()=>{
  const f=fixture({journalAppend:()=>false});await f.ledger.seed();const sent=f.dispatched.length;
  await assert.rejects(f.ledger.capture.runTransaction(async tx=>tx.create(f.ledger.capture.doc(AUDIT),{event:'synthetic'})));
  assert.equal(f.dispatched.length,sent);assert.equal(f.ledger.paths().length,4);
  const ref=f.ledger.capture.doc(f.plan.fixedPaths[0]);
  for(const action of [tx=>tx.update({path:ref.path},{state:'forged'}),tx=>tx.set(ref,{nested:{a:1}},{merge:true}),
    tx=>tx.update(ref,{'publicAccess.expiresAt':SERVER}),tx=>{tx.update(ref,{one:1});tx.update(ref,{two:2});}]){
    await assert.rejects(f.ledger.capture.runTransaction(async tx=>action(tx)));assert.equal(f.dispatched.length,sent);
  }
});

test('wrong association, missing writing receipt, content and nanosecond version drift never bind new credit',async()=>{
  for(const fault of ['path','receipt','content','version','transform']){
    const f=fixture();await f.ledger.seed();const path=f.plan.fixedPaths[2],prior=f.ledger.writes();
    if(fault==='path')f.receipt(row=>{row.writes[0].path=f.plan.fixedPaths[0];return row;});
    if(fault==='receipt')f.receipt(()=>null);
    if(fault==='transform')f.receipt(row=>{row.writes[0].transforms[0].value.nanoseconds++;return row;});
    if(fault==='content'||fault==='version')f.read(p=>{if(p===path){if(fault==='content')f.rows.get(p).extra='unexpected';else f.versions.get(p).nanoseconds++;}});
    await assert.rejects(f.ledger.capture.runTransaction(async tx=>tx.create(f.ledger.capture.doc(path),{state:'quarantine',createdAt:SERVER})));
    assert.equal(f.ledger.writes(),prior);assert.ok(f.ledger.diagnostic());await assert.rejects(f.ledger.validate());
  }
});

test('uncertain witness closure preserves failure and blocks validation without any cleanup execution',async()=>{
  const f=fixture();await f.ledger.seed();f.cancelFail();
  const primary=Error('private primary');
  await assert.rejects(f.ledger.capture.runTransaction(async()=>{throw primary;}),error=>error===primary);
  assert.ok(f.ledger.witnessDiagnostic().some(row=>row.phase==='CANCEL'));
  await assert.rejects(f.ledger.validate());assert.equal(f.ledger.writes(),2);
});

async function composition({decorateFile}={}){
  const f=fixture();await f.ledger.seed();
  const [sourceObject,scanObject]=f.plan.objects,bytes=Buffer.from(f.plan.expectedBytes.utf8);
  const objects=new Map([[sourceObject.path,{generation:'123',metageneration:'1',size:bytes.length,contentType:'application/pdf',
    cacheControl:'private, no-store, max-age=0',metadata:{palUploadAuthorization:f.plan.request.authorizationId,palSecurityStatus:'quarantine'}}]]);
  let copies=0,metadataWrites=0;
  const app={options:{projectId:f.plan.project,storageBucket:sourceObject.bucket}};
  const file=(bucket,path,options)=>{
    assert.ok(f.plan.objects.some(row=>row.bucket===bucket&&row.path===path));
    if(options)assert.equal(options.generation,'123');
    const model={path,bucket,
      getMetadata:async()=>{assert.ok(objects.has(path));return [copy(objects.get(path))];},
      download:async range=>{assert.deepEqual(range,{start:0,end:31});return [bytes];},
      createReadStream:()=>Readable.from([bytes]),
      setMetadata:async patch=>{metadataWrites++;const prior=objects.get(path);objects.set(path,{...prior,...copy(patch),metageneration:String(Number(prior.metageneration)+1)});},
      copy:async(target,settings)=>{
        assert.equal(path,sourceObject.path);assert.equal(target.path,scanObject.path);assert.ok(!objects.has(target.path));
        assert.deepEqual(settings.preconditionOpts,{ifSourceGenerationMatch:123,ifGenerationMatch:0});
        copies++;objects.set(target.path,{generation:'456',metageneration:'1',size:bytes.length,contentType:'application/pdf',metadata:copy(settings.metadata)});
      }};
    return decorateFile?decorateFile(model,{f,objects,bucket,path,options}):model;
  };
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const factory=loadUploadProviderQualificationSource(buildUploadScanQueueSource());
  const runtimeOptions={app,getFirestore:provided=>{assert.equal(provided,app);return f.ledger.capture;},
    getStorage:provided=>{assert.equal(provided,app);return {app,bucket:name=>({name,file:(path,options)=>file(name,path,options)})};},
    HttpsError,FieldValue:{serverTimestamp:()=>SERVER,delete:()=>DELETE},readActivationMode:()=> 'enabled',expectedBucket:sourceObject.bucket,expectedScanBucket:scanObject.bucket};
  const freshRoute=()=>factory({runtimeOptions,
    onCall:(_options,handler)=>handler,serviceAccount:'pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com'}).finalizePublicIntakeUploadV2;
  return {f,freshRoute,objects,counters:()=>({copies,metadataWrites}),scanner:()=>loadUploadFlowFixtureSource().createUploadScanQueueCandidate(runtimeOptions).createScannerProcessor({
    requireScannerContext:context=>{assert.equal(context,'synthetic-server-context');return 'synthetic-scanner@example.invalid';},
    readScannerPrincipal:()=> 'synthetic-scanner@example.invalid',now:()=>Date.now(),Timestamp:Stamp})};
}

test('current six-file callable finalizes through the derived ledger; fresh explicit confirmation after lost delivery makes no writes or copies',async()=>{
  const {f,freshRoute,objects,counters}=await composition();
  const result=await freshRoute()({data:{...f.plan.request}});
  assert.equal(result.status,'quarantined');assert.equal(result.scanQueueStatus,'queued');
  const privateRow=f.rows.get(f.plan.fixedPaths[2]),ordinary=f.rows.get(f.plan.fixedPaths[0]);
  assert.equal(privateRow.payrollIdNotes,f.plan.request.notes);assert.equal(privateRow.payrollIdFiles.length,1);assert.equal(privateRow.payrollIdFiles[0].downloadable,false);
  assert.equal(Object.hasOwn(ordinary,'payrollIdNotes'),false);assert.equal(Object.hasOwn(ordinary,'payrollIdFiles'),false);
  await f.ledger.validate();const count=f.ledger.writes(),sent=f.dispatched.length;
  // Simulated lost DELIVERY after the already-bound commit, not a native RPC
  // ambiguity or browser durability proof. Reconstruct only the actual handler.
  const confirmed=await freshRoute()({data:{...f.plan.request}});
  assert.equal(confirmed.status,'quarantined');assert.equal(f.ledger.writes(),count);assert.equal(f.dispatched.length,sent);
  assert.deepEqual(counters(),{copies:1,metadataWrites:1});assert.equal(objects.size,2);await f.ledger.validate();
});

test('actual generated scanner binds one audit event through the same ledger; fresh terminal replay adds no writes or ownership and never releases',async()=>{
  const {f,freshRoute,scanner}=await composition();await freshRoute()({data:{...f.plan.request}});
  const grant=f.rows.get(f.plan.fixedPaths[1]),body={result:'clean',authorizationId:f.plan.request.authorizationId,intakeId:f.plan.request.intakeId,
    folder:'payrollIdUploads',scanObjectPath:grant.scanObjectPath,scanObjectGeneration:grant.scanObjectGeneration,
    sha256:f.plan.expectedBytes.sha256,clamVersion:'ClamAV synthetic test only',scannedAt:new Date().toISOString(),originalIdentity:copy(grant.objectIdentity)};
  assert.deepEqual(await scanner().record('synthetic-server-context',body),{status:'clean'});
  assert.equal(f.ledger.paths().length,5);assert.equal(f.rows.size,5);assert.equal(f.journalLines.length,2);
  const privateRow=f.rows.get(f.plan.fixedPaths[2]);assert.equal(privateRow.payrollIdFiles[0].downloadable,false);assert.equal(privateRow.payrollIdFiles[0].malwareScanStatus,'clean');
  assert.equal(privateRow.payrollIdNotes,f.plan.request.notes);await f.ledger.validate();
  const writes=f.ledger.writes(),sent=f.dispatched.length;
  assert.deepEqual(await scanner().record('synthetic-server-context',body),{status:'duplicate'});
  assert.equal(f.ledger.writes(),writes);assert.equal(f.dispatched.length,sent);assert.equal(f.ledger.paths().length,5);assert.equal(f.journalLines.length,2);
  await f.ledger.validate();
});

test('complete callable and scanner source flow uses owned metadata binding once and replay never dispatches it again',async()=>{
  let bound=0,originalDispatches=0;const bindings=[];
  const {f,freshRoute,scanner,objects}=await composition({decorateFile:(model,{f,objects,bucket,path})=>{
    const originalSet=model.setMetadata;
    return {...model,setMetadata:async patch=>{
      const prior=copy(objects.get(path)),storage={},ownedBucket={name:bucket,parent:storage};
      let done;
      class ServiceObject {request_(raw,cb){
        originalDispatches++;assert.equal(this,file);assert.equal(raw.uri,'');
        done=Promise.resolve(originalSet(raw.json)).then(()=>{
          const row=objects.get(path);cb(null,{bucket,name:path,generation:row.generation,metageneration:row.metageneration,
            size:String(row.size),contentType:row.contentType,cacheControl:row.cacheControl,metadata:copy(row.metadata)},{});
        },error=>cb(error));return done;
      }}
      class File extends ServiceObject {}
      const file=new File();Object.assign(file,{bucket:ownedBucket,storage,name:path,id:encodeURIComponent(path),baseUrl:'/o',generation:Number(prior.generation)});
      const before={bucket,name:path,generation:prior.generation,metageneration:prior.metageneration,size:String(prior.size),
        contentType:prior.contentType,cacheControl:prior.cacheControl,metadata:copy(prior.metadata)};
      const lines=[],binding=bindUploadFlowOwnedFileRequests({plan:f.plan,kind:'metadata',file,FileType:File,bucket:ownedBucket,storage,
        expectedRequest:ServiceObject.prototype.request_,before,journal:line=>{lines.push(JSON.parse(line));return true;}});
      bound++;
      await new Promise((resolve,reject)=>file.request_({method:'PATCH',uri:'',qs:{generation:Number(prior.generation)},json:patch},error=>error?reject(error):resolve()));
      await done;const observation=binding.take();bindings.push(observation);
      assert.equal(Object.hasOwn(file,'request_'),false);assert.deepEqual(lines.map(e=>e.kind),['PLANNED_SOURCE_METADATA','OBSERVED_SOURCE_METADATA']);
    }};
  }});
  const result=await freshRoute()({data:{...f.plan.request}});assert.equal(result.status,'quarantined');
  assert.equal(bound,1);assert.equal(originalDispatches,1);assert.equal(bindings[0].cleanupReady,false);
  const grant=f.rows.get(f.plan.fixedPaths[1]),body={result:'clean',authorizationId:f.plan.request.authorizationId,intakeId:f.plan.request.intakeId,
    folder:'payrollIdUploads',scanObjectPath:grant.scanObjectPath,scanObjectGeneration:grant.scanObjectGeneration,
    sha256:f.plan.expectedBytes.sha256,clamVersion:'ClamAV synthetic test only',scannedAt:new Date().toISOString(),originalIdentity:copy(grant.objectIdentity)};
  assert.deepEqual(await scanner().record('synthetic-server-context',body),{status:'clean'});
  const count=f.ledger.writes();await freshRoute()({data:{...f.plan.request}});
  assert.deepEqual(await scanner().record('synthetic-server-context',body),{status:'duplicate'});
  assert.equal(f.ledger.writes(),count);assert.equal(bound,1);assert.equal(originalDispatches,1);assert.equal(objects.size,2);
  const privateRow=f.rows.get(f.plan.fixedPaths[2]),ordinary=f.rows.get(f.plan.fixedPaths[0]);
  assert.equal(privateRow.payrollIdFiles[0].downloadable,false);assert.equal(privateRow.payrollIdNotes,f.plan.request.notes);
  assert.equal(Object.hasOwn(ordinary,'payrollIdFiles'),false);assert.equal(Object.hasOwn(ordinary,'payrollIdNotes'),false);await f.ledger.validate();
});
