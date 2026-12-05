import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import {buildUploadFlowRuntimeAssemblySource} from '../tools/package6-upload-flow-runtime-assembly-source.mjs';
import {Stamp,SERVER,DELETE,copy,env,createUploadAssemblyFixture} from './helpers/package6-upload-runtime-fixture.mjs';
import {uploadMutationFixture,uploadRewriteFixture} from './helpers/package6-upload-mutation-fixture.mjs';
import {loadUploadFlowFixtureSource} from './helpers/package6-upload-flow-fixture.mjs';
const fixture=createUploadAssemblyFixture;
test('source assembles exact reviewed journal, observer and ledger without IO or inherited native readiness',()=>{
  const built=buildUploadFlowRuntimeAssemblySource();assert.equal(built.manifest.parts.length,3);assert.equal(built.manifest.executionReady,false);assert.equal(built.manifest.cleanupReady,false);
  const f=fixture(),assembly=f.create();assert.deepEqual(f.events,['open','write','sync']);assert.equal(f.calls(),0);assert.equal(JSON.parse(f.journal[0]).owner,assembly.plan.owner);
  assert.equal(Object.hasOwn(assembly,'cleanup'),false);assert.equal(Object.hasOwn(assembly.capture,'cleanup'),false);assembly.close();assert.equal(f.events.at(-1),'close');
});
test('invalid environment and uncertain journal refuse before seed; no deletion or automatic restart',async()=>{
  const bad=fixture({environment:{...env(),FIRESTORE_EMULATOR_HOST:'remote:8095'}});assert.throws(bad.create,/P6_UPLOAD_ASSEMBLY_CREATE_FAILED/);assert.deepEqual(bad.events,[]);assert.equal(bad.calls(),0);
  const f=fixture({failSync:true});assert.throws(f.create,/P6_UPLOAD_ASSEMBLY_CREATE_FAILED/);assert.equal(f.calls(),0);assert.deepEqual(f.events,['open','write','sync','close']);
  const g=fixture(),assembly=g.create();assembly.close();await assert.rejects(assembly.seed(),/CLOSED/);assert.equal(g.calls(),0);
});
async function completedFlow({witnessed=false,allowDeletes=false,failClose=false}={}){
  const f=fixture({allowDeletes,failClose}),assembly=f.create();await assembly.seed();const plan=assembly.plan,[source,scan]=plan.objects,bytes=Buffer.from(plan.expectedBytes.utf8),objects=new Map([[source.path,{generation:'123',metageneration:'1',size:9,contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',metadata:{palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine'}}]]);
  let copies=0,patches=0;
  const file=(bucket,path,options)=>({path,bucket,getMetadata:async()=>[copy(objects.get(path))],download:async()=>[bytes],createReadStream:()=>Readable.from([bytes]),
    setMetadata:async patch=>{patches++;const previous=objects.get(path);objects.set(path,{...previous,...copy(patch),metageneration:'2'});},
    copy:async(target,settings)=>{copies++;assert.equal(objects.has(target.path),false);objects.set(target.path,{generation:'456',metageneration:'1',size:9,contentType:'application/pdf',cacheControl:settings.cacheControl,metadata:copy(settings.metadata)});}});
  const app={options:{projectId:plan.project,storageBucket:source.bucket}};
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const connected=witnessed?objectLifecyclePorts(assembly,objects):null;
  if(connected){connected.provider.app=app;objects.clear();await connected.create();}
  const runtime=loadUploadFlowFixtureSource().createUploadScanQueueCandidate({app,getFirestore:()=>assembly.capture,getStorage:()=>connected?.provider??({app,bucket:name=>({name,file:(path,options)=>file(name,path,options)})}),HttpsError,
    FieldValue:{serverTimestamp:()=>SERVER,delete:()=>DELETE},readActivationMode:()=> 'enabled',expectedBucket:source.bucket,expectedScanBucket:scan.bucket});
  const finalize=()=>runtime.createFinalizer().finalize({data:{...plan.request}}).catch(()=>assert.fail(JSON.stringify(assembly.diagnostic())));
  assert.equal((await finalize()).status,'quarantined');await assembly.validateDocuments();const beforeReplay=f.calls();assert.equal((await finalize()).status,'quarantined');
  assert.equal(assembly.diagnostic().documentWrites>2,true);if(!connected){assert.equal(copies,1);assert.equal(patches,1);}
  const grant=f.rows.get(plan.fixedPaths[1]),scanBody={result:'clean',authorizationId:plan.request.authorizationId,intakeId:plan.request.intakeId,folder:'payrollIdUploads',scanObjectPath:grant.scanObjectPath,scanObjectGeneration:grant.scanObjectGeneration,sha256:plan.expectedBytes.sha256,clamVersion:'synthetic only',scannedAt:new Date().toISOString(),originalIdentity:copy(grant.objectIdentity)};
  const scanner=runtime.createScannerProcessor({requireScannerContext:()=> 'synthetic-scanner@example.invalid',readScannerPrincipal:()=> 'synthetic-scanner@example.invalid',now:()=>Date.now(),Timestamp:Stamp});
  assert.deepEqual(await scanner.record('synthetic',scanBody),{status:'clean'});const count=assembly.diagnostic().documentWrites;
  assert.deepEqual(await scanner.record('synthetic',scanBody),{status:'duplicate'});assert.equal(assembly.diagnostic().documentWrites,count);
  await assembly.validateDocuments();assert.equal(f.rows.size,5);assert.equal(objects.size,2);assert.equal(f.journal.length,connected?8:2);assert.equal(JSON.parse(f.journal.at(-1)).kind,'PLANNED_AUDIT_WRITE');
  assert.equal(Object.hasOwn(f.rows.get(plan.fixedPaths[0]),'payrollIdNotes'),false);assert.equal(f.rows.get(plan.fixedPaths[2]).payrollIdFiles[0].downloadable,false);assert.ok(f.calls()>beforeReplay);
  return {f,assembly,plan,objects};
}
function objectLifecyclePorts(assembly,objects){
  const plan=assembly.plan,mutation=uploadMutationFixture({plan}),rewrite=uploadRewriteFixture({plan});
  const storage={app:{options:{projectId:plan.project,storageBucket:plan.objects[0].bucket}}};
  class Bucket{
    constructor(name){this.name=name;this.parent=storage;}
    file(path,options){const f=new File();Object.assign(f,{name:path,path,bucket:this,storage,baseUrl:'/o',id:encodeURIComponent(path),generation:options?.generation===undefined?undefined:Number(options.generation)});return f;}
    request(raw,callback){
      assert.deepEqual(raw,rewrite.options);assert.equal(objects.has(plan.objects[1].path),false);
      const row={...copy(rewrite.response.resource),size:9,cacheControl:raw.json.cacheControl,metadata:copy(raw.json.metadata)};
      objects.set(plan.objects[1].path,row);return callback(null,copy(rewrite.response));
    }
  }
  class Parent{
    request_(raw,callback){
      if(raw.method==='POST'){
        assert.equal(objects.has(this.name),false);assert.equal(raw.qs.ifGenerationMatch,0);
        objects.set(this.name,{...copy(mutation.create.response),size:9});return callback(null,copy(mutation.create.response),{});
      }
      assert.equal(raw.method,'PATCH');assert.equal(objects.get(this.name).generation,String(this.generation));
      objects.set(this.name,{...copy(mutation.patch.response),size:9});return callback(null,copy(mutation.patch.response),{});
    }
  }
  class File extends Parent{
    getMetadata(){return Promise.resolve([copy(objects.get(this.name))]);}
    download(){return Promise.resolve([Buffer.from(plan.expectedBytes.utf8)]);}
    createReadStream(){return Readable.from([Buffer.from(plan.expectedBytes.utf8)]);}
    startSimpleUpload_(duplex,settings){duplex._writable={};const raw={method:'POST',uri:mutation.create.request.uri,qs:{...mutation.create.request.qs},timeout:0,maxRetries:0,
      multipart:[{'Content-Type':'application/json',body:JSON.stringify(settings.metadata)},{'Content-Type':'application/pdf',body:duplex._writable}],[Symbol.for('GCCL_GCS_CMD')]:undefined};
      return this.request_(raw,error=>this.completed(error));}
    save(bytes,settings){assert.deepEqual(bytes,Buffer.from(plan.expectedBytes.utf8));return new Promise((resolve,reject)=>{this.completed=error=>error?reject(error):resolve();this.startSimpleUpload_({_writable:null},settings);});}
    setMetadata(patch){return assembly.patchSourceObject({file:this,FileType:File,bucket:this.bucket,storage,expectedRequest:Parent.prototype.request_},()=>new Promise((resolve,reject)=>{
      this.request_({method:'PATCH',uri:'',qs:{generation:this.generation},json:patch},(error,body,response)=>error?reject(error):resolve([body,response]));}));}
    copy(target,settings){assert.equal(settings.preconditionOpts.ifGenerationMatch,0);assert.equal(target.name,plan.objects[1].path);
      return assembly.copySourceObject({file:this,FileType:File,bucket:this.bucket,storage,expectedRequest:Bucket.prototype.request},()=>new Promise((resolve,reject)=>{
        this.bucket.request({...rewrite.options,json:{contentType:settings.contentType,cacheControl:settings.cacheControl,metadata:settings.metadata}},(error,body)=>error?reject(error):resolve([target,body]));}));}
  }
  const buckets=new Map(plan.objects.map(row=>[row.bucket,new Bucket(row.bucket)]));
  storage.bucket=name=>buckets.get(name);
  return {provider:storage,async create({after=()=>{}}={}){const bucket=buckets.get(plan.objects[0].bucket),file=bucket.file(plan.objects[0].path,{generation:0});
    await assembly.createSourceObject({file,FileType:File,bucket,storage,expectedRequest:Parent.prototype.request_,expectedStart:File.prototype.startSimpleUpload_},
      async()=>{await file.save(Buffer.from(plan.expectedBytes.utf8),{resumable:false,validation:false,preconditionOpts:{ifGenerationMatch:0},metadata:mutation.create.request.metadata});await after();});}};
}

function cleanupDeletePorts(plan,objects,{beforeDelete=()=>{}}={}){
  let calls=0;
  class Storage{request(raw,callback){const index=plan.objects.findIndex(object=>raw.uri===`b/${object.bucket}/o/${encodeURIComponent(object.path)}`);assert.notEqual(index,-1);
    if(!Object.hasOwn(raw,'method'))return objects.has(plan.objects[index].path)?callback(null,copy(objects.get(plan.objects[index].path))):callback(Object.assign(Error('synthetic absent'),{code:404}));calls++;
    const object=plan.objects[index],row=objects.get(object.path);beforeDelete(object.path);
    if(!row||raw.qs.generation!==Number(row.generation)||raw.qs.ifGenerationMatch!==Number(row.generation)||raw.qs.ifMetagenerationMatch!==Number(row.metageneration))return callback(Object.assign(Error('synthetic version changed'),{code:412}));
    objects.delete(object.path);return callback(null,{});}}
  const storage=new Storage();storage.retryOptions={autoRetry:false};
  class File{delete(options){return new Promise((resolve,reject)=>storage.request({method:'DELETE',uri:`b/${this.bucket.name}/o/${encodeURIComponent(this.name)}`,qs:{generation:this.generation,...options},interceptors_:[]},(error,reply)=>error?reject(error):resolve([reply])));}
    getMetadata(){return new Promise((resolve,reject)=>storage.request({uri:`b/${this.bucket.name}/o/${encodeURIComponent(this.name)}`,qs:{generation:this.generation},interceptors_:[]},(error,body)=>error?reject(error):resolve([body])));}}
  return {calls:()=>calls,deletions:plan.objects.map(object=>{const bucket={name:object.bucket,parent:storage},file=new File(),row=objects.get(object.path);
    Object.assign(file,{bucket,storage,name:object.path,baseUrl:'/o',id:encodeURIComponent(object.path),generation:Number(row.generation)});
    return {file,FileType:File,bucket,storage,StorageType:Storage,expectedDelete:File.prototype.delete,expectedRequest:Storage.prototype.request,expectedGetMetadata:File.prototype.getMetadata};})};
}

test('creation, metadata, copy, finalizer and scanner use one exact eight-line synced journal',async()=>{
  const {f,assembly,plan,objects}=await completedFlow({witnessed:true});
  assert.equal(assembly.diagnostic().objects.phase,'COPIED');assert.equal(f.journal.length,8);
  assert.deepEqual(f.journal.slice(1).map(line=>JSON.parse(line).kind),['PLANNED_SOURCE_CREATE','OBSERVED_SOURCE_CREATE','PLANNED_SOURCE_METADATA','OBSERVED_SOURCE_METADATA','PLANNED_REWRITE','OBSERVED_REWRITE_RESPONSE','PLANNED_AUDIT_WRITE']);
  assert.equal(f.events.filter(event=>event==='sync').length,8);
  const ports=cleanupPorts(plan,objects);ports.receipt=assembly.witnessedCopyReceipt();
  const preview=await assembly.prepareCleanupPreview(ports);assert.equal(preview.contentAndVersionsMatch,true);
  assert.equal(preview.ownershipCredit,false);assert.equal(preview.cleanupReady,false);assert.equal(objects.size,2);assert.equal(f.rows.size,5);assembly.close();
});
test('connected fixture seals witnesses and journal then conditionally removes only its modeled records and versions',async()=>{
  const {f,assembly,plan,objects}=await completedFlow({witnessed:true,allowDeletes:true}),ports=cleanupPorts(plan,objects),deletion=cleanupDeletePorts(plan,objects);
  const result=await assembly.cleanupFixture({...ports,...deletion});assert.equal(result.fixtureRecordsAbsent,true);assert.equal(result.fixtureObjectVersionsAbsent,true);assert.equal(result.nativeQualified,false);
  assert.equal(deletion.calls(),2);assert.equal(objects.size,0);assert.equal(f.rows.size,0);assert.equal(f.journal.length,8);assert.equal(f.events.at(-1),'close');
  assert.equal(assembly.diagnostic().cleanupComplete,true);assert.equal(assembly.diagnostic().closed,true);
  await assert.rejects(assembly.seed());await assert.rejects(assembly.cleanupFixture({...ports,...deletion}));assert.equal(deletion.calls(),2);
});
test('matching preview and caller receipt cannot authorize cleanup without captured creation and copy lifecycle',async()=>{
  const {f,assembly,plan,objects}=await completedFlow(),deletion=cleanupDeletePorts(plan,objects);
  await assert.rejects(assembly.cleanupFixture({...cleanupPorts(plan,objects),...deletion}));assert.equal(deletion.calls(),0);assert.equal(f.rows.size,5);assert.equal(objects.size,2);assembly.close();
});
test('lost creation acknowledgement retains its object and journal without receipt promotion or resend',async()=>{
  const f=fixture(),assembly=f.create();await assembly.seed();const objects=new Map(),ports=objectLifecyclePorts(assembly,objects);
  await assert.rejects(ports.create({after:()=>{throw Error('synthetic lost acknowledgement');}}));
  assert.equal(objects.size,1);assert.equal(f.journal.length,3);assert.equal(assembly.diagnostic().objects.unsafe,true);assert.throws(()=>assembly.witnessedCopyReceipt());
  await assert.rejects(ports.create());assert.equal(objects.size,1);assert.equal(f.journal.length,3);assembly.close();
});
test('document drift after first conditional object removal stops further cleanup and preserves partial status',async()=>{
  const {f,assembly,plan,objects}=await completedFlow({witnessed:true,allowDeletes:true});
  const deletion=cleanupDeletePorts(plan,objects,{beforeDelete:()=>{f.rows.get(plan.fixedPaths[0]).unexpected='changed';}});
  await assert.rejects(assembly.cleanupFixture({...cleanupPorts(plan,objects),...deletion}));
  assert.equal(deletion.calls(),1);assert.equal(objects.size,1);assert.equal(f.rows.size,5);assert.equal(assembly.diagnostic().cleanupComplete,false);
  await assert.rejects(assembly.cleanupFixture({}));assert.equal(deletion.calls(),1);assembly.close();
});
test('uncertain journal closure prevents every cleanup call and records its separate fixed phase',async()=>{
  const {f,assembly,plan,objects}=await completedFlow({witnessed:true,allowDeletes:true,failClose:true}),deletion=cleanupDeletePorts(plan,objects);
  await assert.rejects(assembly.cleanupFixture({...cleanupPorts(plan,objects),...deletion}),/CLOSURE_UNCERTAIN/);
  assert.equal(deletion.calls(),0);assert.equal(f.rows.size,5);assert.equal(objects.size,2);
  assert.ok(assembly.diagnostic().failures.includes('JOURNAL_CLOSE'));assert.equal(assembly.diagnostic().cleanupComplete,false);assert.throws(()=>assembly.close(),/CLOSE_FAILED/);
});
test('close during document-cleanup read stops all later document-delete dispatches',async()=>{
  const {f,assembly,plan,objects}=await completedFlow({witnessed:true,allowDeletes:true}),deletion=cleanupDeletePorts(plan,objects);
  const original=f.db.doc.bind(f.db);let release,entered,held=false,deletes=0;const ready=new Promise(resolve=>{entered=resolve;}),hold=new Promise(resolve=>{release=resolve;});
  f.db.doc=path=>{const ref=original(path);return {...ref,get:async()=>{const result=await ref.get();if(objects.size===0&&!held){held=true;entered();await hold;}return result;},delete:async options=>{deletes++;return ref.delete(options);}};};
  const pending=assembly.cleanupFixture({...cleanupPorts(plan,objects),...deletion});await ready;assert.throws(()=>assembly.close(),/CLOSE_FAILED/);release();await assert.rejects(pending);
  assert.equal(deletes,0);assert.equal(f.rows.size,5);assert.equal(objects.size,0);assert.equal(assembly.diagnostic().cleanupComplete,false);assert.throws(()=>assembly.close(),/CLOSE_FAILED/);
});
test('synchronous close in first document removal stops the remaining removal dispatches',async()=>{
  const {f,assembly,plan,objects}=await completedFlow({witnessed:true,allowDeletes:true}),deletion=cleanupDeletePorts(plan,objects);
  const original=f.db.doc.bind(f.db);let deletes=0;
  f.db.doc=path=>{const ref=original(path);return {...ref,delete:async options=>{deletes++;if(deletes===1)assert.throws(()=>assembly.close(),/CLOSE_FAILED/);return ref.delete(options);}};};
  await assert.rejects(assembly.cleanupFixture({...cleanupPorts(plan,objects),...deletion}));assert.equal(deletes,1);assert.equal(f.rows.size,4);assert.equal(objects.size,0);
  assert.equal(assembly.diagnostic().cleanupComplete,false);assert.throws(()=>assembly.close(),/CLOSE_FAILED/);
});
test('live external resource poison after cleanup options exist stops all later destructive dispatch',async()=>{
  const {f,assembly,plan,objects}=await completedFlow({witnessed:true,allowDeletes:true});let healthy=true;
  assembly.bindResourceHealthCheck(()=>{if(!healthy)throw Error('PRIVATE late stream failure');return true;});
  const deletion=cleanupDeletePorts(plan,objects,{beforeDelete:()=>{healthy=false;}});
  await assert.rejects(assembly.cleanupFixture({...cleanupPorts(plan,objects),...deletion}));assert.equal(deletion.calls(),1);assert.equal(objects.size,1);assert.equal(f.rows.size,5);
  assert.equal(assembly.diagnostic().resourceHealthBound,true);assert.ok(assembly.diagnostic().failures.includes('RESOURCE_HEALTH'));assert.equal(assembly.diagnostic().cleanupComplete,false);assert.throws(()=>assembly.close(),/CLOSE_FAILED/);
});
test('resource-health registration cannot be replaced or synchronously reenter assembly operations',async()=>{
  const f=fixture(),assembly=f.create();assembly.bindResourceHealthCheck(()=>true);
  assert.throws(()=>assembly.bindResourceHealthCheck(()=>true),/RESOURCE_HEALTH_DENIED/);assert.equal(f.calls(),0);assembly.close();
  const g=fixture(),other=g.create();assert.throws(()=>other.bindResourceHealthCheck(()=>other.witnessedCopyReceipt()),/RESOURCE_HEALTH_DENIED/);
  assert.ok(other.diagnostic().failures.includes('HEALTH_REENTRY'));assert.equal(g.calls(),0);other.close();
});
test('asynchronous or non-true health cannot admit work or leak an unhandled native Promise rejection',async()=>{
  for(const check of [()=>undefined,()=>false,()=>Promise.reject(Error('PRIVATE async health failure'))]){
    const f=fixture(),assembly=f.create();assert.throws(()=>assembly.bindResourceHealthCheck(check),/RESOURCE_HEALTH_DENIED/);
    await assert.rejects(assembly.seed());await Promise.resolve();assert.equal(f.calls(),0);assert.equal(f.rows.size,0);assembly.close();
  }
});
test('assembled actual callable, queue and scanner share witnessed documents and synced journal, preserving replay',async()=>{
  const {f,assembly,plan,objects}=await completedFlow();
  const preview=await assembly.prepareCleanupPreview(cleanupPorts(plan,objects));assert.equal(preview.contentAndVersionsMatch,true);assert.equal(preview.documentPaths.length,5);assert.equal(preview.candidate.requests.length,2);
  assert.equal(preview.cleanupReady,false);assert.equal(preview.ownershipCredit,false);assert.equal(preview.executionReady,false);assert.equal(objects.size,2);assert.equal(f.rows.size,5);assembly.close();
});
test('whole-manifest preview rejects document content and version changes during object readback',async()=>{
  for(const kind of ['content','version']){
    const {f,assembly,plan,objects}=await completedFlow();let changed=false;
    const ports=cleanupPorts(plan,objects,{afterRead:()=>{if(changed)return;changed=true;
      const path=plan.fixedPaths[0];if(kind==='content')f.rows.get(path).unexpected=true;
      else{const previous=f.versions.get(path);f.versions.set(path,new Stamp(previous.seconds,previous.nanoseconds+1));}}});
    await assert.rejects(assembly.prepareCleanupPreview(ports));assert.equal(changed,true);
    assert.equal(f.rows.size,5);assert.equal(objects.size,2);assert.equal(assembly.diagnostic().cleanupReady,false);assembly.close();
  }
});
test('matching object observations cannot promote an incomplete document fixture into a whole-manifest preview',async()=>{
  const completed=await completedFlow();completed.assembly.close();
  const f=fixture(),assembly=f.create();await assembly.seed();let objectReads=0;
  await assert.rejects(assembly.prepareCleanupPreview(cleanupPorts(assembly.plan,completed.objects,{beforeRead:()=>objectReads++})),/MANIFEST_INCOMPLETE/);
  assert.equal(objectReads,0);assert.equal(f.rows.size,2);assert.equal(completed.objects.size,2);assembly.close();
});
test('whole-manifest preview rejects changed object identity, metadata and mismatched copy receipt',async()=>{
  for(const kind of ['generation','metageneration','metadata','receipt']){
    const {f,assembly,plan,objects}=await completedFlow(),ports=cleanupPorts(plan,objects);
    if(kind==='receipt')ports.receipt.destination.generation='789';
    else{const row=objects.get(plan.objects[1].path);if(kind==='metadata')row.metadata={...row.metadata,unexpected:'denied'};else row[kind]='789';}
    await assert.rejects(assembly.prepareCleanupPreview(ports));assert.equal(f.rows.size,5);assert.equal(objects.size,2);
    assert.equal(Object.hasOwn(assembly,'cleanup'),false);assembly.close();
  }
});
test('close during either object readback prevents stale preview publication and preserves records',async()=>{
  for(const index of [0,1]){
    const {f,assembly,plan,objects}=await completedFlow();let stopped=false;
    const ports=cleanupPorts(plan,objects,{afterRead:path=>{if(path!==plan.objects[index].path)return;stopped=true;assert.throws(()=>assembly.close(),/CLOSE_FAILED/);}});
    await assert.rejects(assembly.prepareCleanupPreview(ports));assert.equal(stopped,true);
    assert.equal(assembly.diagnostic().closed,true);assert.ok(assembly.diagnostic().failures.includes('BUSY_CLOSE'));
    assert.equal(f.rows.size,5);assert.equal(objects.size,2);assert.throws(()=>assembly.close(),/CLOSE_FAILED/);
  }
});
test('preview captures copy receipt before awaiting ports rather than trusting later caller mutations',async()=>{
  const {f,assembly,plan,objects}=await completedFlow();let ports;
  ports=cleanupPorts(plan,objects,{afterRead:()=>{ports.receipt.destination.generation='789';}});
  const preview=await assembly.prepareCleanupPreview(ports);assert.equal(preview.contentAndVersionsMatch,true);
  assert.equal(preview.candidate.requests[1].generation,'456');assert.equal(preview.ownershipCredit,false);
  assert.equal(f.rows.size,5);assert.equal(objects.size,2);assembly.close();
});
function cleanupPorts(plan,objects,{afterRead=()=>{},beforeRead=()=>{}}={}){
  const storage={},buckets=plan.objects.map(o=>({name:o.bucket,parent:storage}));
  class File{getMetadata(){beforeRead(this.name);const object=plan.objects.find(o=>o.path===this.name),row=objects.get(this.name);return Promise.resolve([{...copy(row),bucket:object.bucket,name:object.path,size:String(row.size)}]);}
    createReadStream(){afterRead(this.name);return Readable.from([Buffer.from(plan.expectedBytes.utf8)]);}}
  const options=plan.objects.map((o,i)=>{const row=objects.get(o.path),file=new File();Object.assign(file,{bucket:buckets[i],storage,name:o.path,baseUrl:'/o',id:encodeURIComponent(o.path),generation:Number(row.generation)});
    return {file,FileType:File,bucket:buckets[i],storage,generation:row.generation,metageneration:row.metageneration,expectedGetMetadata:File.prototype.getMetadata,expectedCreateReadStream:File.prototype.createReadStream};});
  return {source:options[0],destination:options[1],receipt:{version:1,request:1,sourceGeneration:'123',sourceMetageneration:'2',
    destination:{bucket:plan.objects[1].bucket,name:plan.objects[1].path,generation:'456',metageneration:'1',size:'9',contentType:'application/pdf'},ownershipCredit:false,cleanupReady:false}};
}
test('assembly closes immediately against stale capture and preserves uncertain in-flight witness/journal',async()=>{
  const f=fixture(),assembly=f.create();await assembly.seed();let resolve,entered;const ready=new Promise(r=>{entered=r;}),held=new Promise(r=>{resolve=r;});
  const pending=assembly.capture.runTransaction(async tx=>{entered();await held;tx.update(assembly.capture.doc(assembly.plan.fixedPaths[0]),{state:'must not write'});});
  await ready;const calls=f.calls();assert.throws(()=>assembly.close(),/CLOSE_FAILED/);assert.equal(assembly.diagnostic().closed,true);assert.ok(assembly.diagnostic().failures.includes('BUSY_CLOSE'));assert.notEqual(f.events.at(-1),'close');
  resolve();await assert.rejects(pending,/CLOSED/);assert.equal(f.calls(),calls);assert.throws(()=>assembly.close(),/CLOSE_FAILED/);assert.equal(f.events.at(-1),'close');await assert.rejects(assembly.capture.runTransaction(async()=>{}),/CLOSED/);
});
test('bounded parallel reads cannot overlap a write scope or convert foreign references into authority',async()=>{
  const f=fixture(),assembly=f.create();await assembly.seed();const calls=f.calls(),original=f.db.doc.bind(f.db),release=[];
  f.db.doc=path=>{const ref=original(path);return {...ref,get:()=>new Promise(resolve=>release.push(()=>ref.get().then(resolve)))};};
  const ref=assembly.capture.doc(assembly.plan.fixedPaths[0]),read=ref.get();
  await assert.rejects(assembly.capture.runTransaction(async()=>{}),/REENTRY/);assert.equal(f.calls(),calls);
  release.forEach(fn=>fn());await assert.rejects(read,/CLOSED/);assembly.close();assert.equal(assembly.diagnostic().readers,0);
  const g=fixture(),other=g.create();await other.seed();
  await assert.rejects(other.capture.runTransaction(async tx=>tx.update({path:other.plan.fixedPaths[0]},{state:'forged'})),/REFERENCE_DENIED/);
  assert.equal(g.calls(),1);other.close();
});
test('captured snapshots expose data only, never native reference/client mutation capabilities',async()=>{
  const f=fixture(),assembly=f.create();await assembly.seed();const original=f.db.doc.bind(f.db);let escaped=0;
  f.db.doc=path=>{const ref=original(path);return {...ref,get:async()=>({...await ref.get(),ref:{delete:()=>escaped++,update:()=>escaped++,firestore:f.db}})};};
  const ref=assembly.capture.doc(assembly.plan.fixedPaths[0]),snapshot=await ref.get();
  assert.equal(Object.hasOwn(snapshot,'ref'),false);assert.equal(Object.hasOwn(snapshot,'firestore'),false);assert.equal(snapshot.exists,true);assert.equal(snapshot.data().fixtureOwner,assembly.plan.owner);
  const detached=snapshot.data();detached.fixtureOwner='changed local copy';assert.equal(snapshot.data().fixtureOwner,assembly.plan.owner);assert.equal(f.rows.get(assembly.plan.fixedPaths[0]).fixtureOwner,assembly.plan.owner);
  await assembly.capture.runTransaction(async tx=>{const result=await tx.get(ref);assert.equal(Object.hasOwn(result,'ref'),false);});
  assembly.close();assert.throws(()=>snapshot.data(),/CLOSED/);assert.equal(escaped,0);
});
test('saved transaction methods are revoked after callback resolution, including during the next scope',async()=>{
  const f=fixture(),assembly=f.create();await assembly.seed();const ref=assembly.capture.doc(assembly.plan.fixedPaths[0]);let old;
  await assembly.capture.runTransaction(async tx=>{old=tx;return 'first';});const reads=f.reads(),calls=f.calls();
  await assert.rejects(old.get(ref),/TRANSACTION_CLOSED/);assert.equal(f.reads(),reads);
  assert.throws(()=>old.update(ref,{state:'stale'}),/TRANSACTION_CLOSED/);assert.equal(f.calls(),calls);
  await assembly.capture.runTransaction(async()=>{await assert.rejects(old.get(ref),/TRANSACTION_CLOSED/);});assembly.close();
});
test('abandoned transaction reads cannot publish after callback expiry; retry callbacks have separate lifetimes',async()=>{
  const f=fixture(),assembly=f.create();await assembly.seed();const original=f.db.doc.bind(f.db);let release,abandoned;
  f.db.doc=path=>{const ref=original(path);return {...ref,get:()=>new Promise(resolve=>{release=()=>ref.get().then(resolve);})};};
  const ref=assembly.capture.doc(assembly.plan.fixedPaths[0]),calls=f.calls();
  await assert.rejects(assembly.capture.runTransaction(async tx=>{abandoned=tx.get(ref);}),/READ_UNSETTLED/);
  assert.equal(assembly.diagnostic().transactionReaders,1);assert.throws(()=>assembly.close(),/CLOSE_FAILED/);assert.notEqual(f.events.at(-1),'close');
  release();await assert.rejects(abandoned,/TRANSACTION_CLOSED/);assert.equal(f.calls(),calls);assert.equal(assembly.diagnostic().transactionReaders,0);assert.throws(()=>assembly.close(),/CLOSE_FAILED/);assert.equal(f.events.at(-1),'close');
  const g=fixture(),retry=g.create();await retry.seed();const native=g.db.runTransaction.bind(g.db);let previous,attempt=0;
  g.db.runTransaction=async callback=>{await callback({get:r=>r.get()});return native(callback);};
  assert.equal(await retry.capture.runTransaction(async tx=>{attempt++;if(attempt===1){previous=tx;return 'discarded';}await assert.rejects(previous.get(retry.capture.doc(retry.plan.fixedPaths[0])),/TRANSACTION_CLOSED/);return 'current';}),'current');
  assert.equal(attempt,2);assert.equal(retry.diagnostic().documentWrites,2);retry.close();
});
test('snapshot arrays cannot run custom map, index accessors or subclass hooks to leak native references',async()=>{
  for(const kind of ['map','getter','subclass']){
    const f=fixture(),assembly=f.create();await assembly.seed();let invoked=0;
    const array=kind==='subclass'?new(class extends Array{})():[];
    if(kind==='map')array.map=()=>{invoked++;return {ref:f.db};};
    else if(kind==='getter')Object.defineProperty(array,'0',{enumerable:true,get(){invoked++;return f.db;}});
    // Deliver raw injected snapshot data at the boundary under review; do not
    // let the memory database's ordinary clone execute the hostile array first.
    const original=f.db.doc.bind(f.db);
    f.db.doc=path=>{const ref=original(path);return {...ref,get:async()=>({...await ref.get(),data:()=>({...f.rows.get(path),extra:array})})};};
    await assert.rejects(assembly.capture.doc(assembly.plan.fixedPaths[0]).get(),/SNAPSHOT_DENIED/);assert.equal(invoked,0);assembly.close();
  }
});
