import test from 'node:test';
import assert from 'node:assert/strict';
import {prepareDocumentFlowRuntimePlan,prepareDocumentFlowJourneyPlan} from '../tools/package6-document-flow-runtime-plan.mjs';
import {createDocumentFlowJournal,createDocumentFlowJourneyJournal} from '../tools/package6-document-flow-runtime-journal.mjs';
import {createDocumentFlowIssuerScope} from '../tools/package6-document-flow-runtime-issuer.mjs';
import {createDocumentFlowSessionObserverPreparation,createDocumentFlowJourneySessionObserverPreparation} from '../tools/package6-document-flow-runtime-session-observer-source.mjs';
const uri = 'https://storage.googleapis.com/upload/storage/v1/b/synthetic-observer-source/o?upload_id=private-model-session';
const invocation = '12345678-1234-4567-89ab-123456789abc', digest = 'a'.repeat(64);
const denied = {message: 'P6_DOCUMENT_SESSION_OBSERVER_DENIED'};
class Stamp {constructor(seconds, nanoseconds) {this.seconds = seconds; this.nanoseconds = nanoseconds;}}
function deferred() {let resolve, reject; const promise = new Promise((a, b) => {resolve = a; reject = b;}); return {promise, resolve, reject};}
function fixture({construct = true, ownRequest = false} = {}) {
  const f = {events: [], rows: [], calls: 0, fileCalls: 0, predicateCalls: 0, failFsync: false, onFsync: null};
  f.plan = prepareDocumentFlowRuntimePlan({owner: 'p6document-' + 'd'.repeat(32), sourceBucket: 'synthetic-observer-source', scanBucket: 'synthetic-observer-scan'});
  f.journal = createDocumentFlowJournal(f.plan, {openSync() {return 7;}, writeSync(fd, b) {f.rows.push(b.toString()); f.events.push('write'); return b.length;},
    fsyncSync() {f.events.push('fsync'); if (f.failFsync) throw Error('PRIVATE_FSYNC_FAILURE'); f.onFsync?.();}, closeSync() {f.events.push('journal-close');}});
  f.scope = createDocumentFlowIssuerScope({plan: f.plan, journal: f.journal, Timestamp: Stamp});
  f.scope.beginSeed(digest); f.scope.seedCommitted({path: f.plan.intakePath, created: true, updateTime: new Stamp(1, 0), requestSha256: digest, responseSha256: digest});
  f.paths = f.scope.allocateGrant('actual-model-grant'); f.scope.beginGrantCommit({grantAbsent: true, requestSha256: digest});
  f.scope.grantCommitted({requestSha256: digest, responseSha256: digest, grantCreated: true, grantUpdateTime: new Stamp(2, 0), intakeUpdateTime: new Stamp(2, 0), commitTime: new Stamp(2, 0)});
  f.spec = {metadata: {contentType: 'application/pdf', cacheControl: 'private, no-store, max-age=0',
    contentDisposition: 'attachment; filename="synthetic-document.pdf"', metadata: {palUploadAuthorization: 'actual-model-grant', palSecurityStatus: 'quarantine'}}, origin: '*', preconditionOpts: {ifGenerationMatch: 0}};
  f.raw = () => ({method: 'POST', url: `https://storage.googleapis.com/upload/storage/v1/b/${f.plan.sourceBucket}/o`,
    params: {name: f.paths.sourcePath, uploadType: 'resumable', ifGenerationMatch: 0},
    data: {cacheControl: f.spec.metadata.cacheControl, contentDisposition: f.spec.metadata.contentDisposition, metadata: {...f.spec.metadata.metadata}},
    headers: {'X-Upload-Content-Type': 'application/pdf', Origin: '*', 'User-Agent': 'observer-fixture',
      'x-goog-api-client': `gl-node/22.23.2 gccl/8.4.0-cjs gccl-invocation-id/${invocation}`, 'x-goog-gcs-idempotency-token': invocation},
    validateStatus() {f.predicateCalls++; throw Error('must not execute predicate');}});
  f.response = {status: 200, headers: [{name: 'Location', value: uri}], data: {}};
  f.clientPrototype = {async request(raw) {f.calls++; f.events.push('provider'); f.receiver = this; f.rawObserved = raw;
    return f.clientImpl ? await f.clientImpl(raw) : f.response;}};
  f.client = Object.create(f.clientPrototype);
  if (ownRequest) Object.defineProperty(f.client, 'request', {value: f.clientPrototype.request, configurable: true, enumerable: true, writable: false});
  f.initialOwn = Object.getOwnPropertyDescriptor(f.client, 'request');
  f.storage = {authClient: f.client, retryOptions: {autoRetry: false, maxRetries: 0}};
  f.filePrototype = {async createResumableUpload(spec) {
    f.fileCalls++; f.events.push('file'); f.fileReceiver = this; f.specObserved = spec; f.guard = f.client.request;
    if (f.fileImpl) return await f.fileImpl(spec);
    f.sent = f.raw(); f.beforeRequest?.(f.sent);
    try {f.seenResponse = await this.storage.authClient.request(f.sent);} catch (error) {f.seenProviderError = error; throw error;}
    f.afterResponse?.(); f.result = [uri]; return f.result;
  }};
  f.file = Object.assign(Object.create(f.filePrototype), {storage: f.storage, bucket: {parent: f.storage, name: f.plan.sourceBucket}, name: f.paths.sourcePath});
  f.options = () => ({plan: f.plan, issuerScope: f.scope, journal: f.journal, file: f.file, storage: f.storage, authClient: f.client, authorizationId: 'actual-model-grant'});
  if (construct) f.observer = createDocumentFlowSessionObserverPreparation(f.options());
  return f;
}
function flags(f) {
  const state = f.observer.diagnostic();
  for (const key of ['executionReady', 'nativeQualified', 'ownershipCredit', 'cleanupReady']) assert.equal(state[key], false);
  const text = JSON.stringify(state);
  for (const secret of [uri, invocation, 'private-model-session', 'PRIVATE_', f.plan.sourceBucket, f.paths.sourcePath]) assert.equal(text.includes(secret), false);
  assert.equal(typeof f.observer.cleanup, 'undefined'); return state;
}

async function journeyFixture({modelJournal=false}={}){
  // Reuse the ACTUAL issuer + current capture/binding/ledger/journal fixture.
  // Only its Storage port is replaced with this explicit provider/File model.
  const {createDocumentHookHostFixture}=await import('./helpers/package6-document-hook-host-fixture.mjs');
  const host=await createDocumentHookHostFixture(),state={host,calls:0,observers:[],requests:[]};
  let journal=host.journal;
  if(modelJournal){
    // Separate targeted fsync test: real journey journal, injected IO and
    // explicitly modeled grant/health. NOT actual host grant association.
    const plan=prepareDocumentFlowJourneyPlan({owner:'p6document-'+'b'.repeat(32),sourceBucket:host.plan.sourceBucket,scanBucket:host.plan.scanBucket});
    journal=createDocumentFlowJourneyJournal(plan,{openSync:()=>9,writeSync(fd,b){return b.length;},fsyncSync(){if(state.failFsync)throw Error('PRIVATE_FSYNC');},closeSync(){}});
    const token=journal.before({kind:'JOURNEY_WRITE',paths:['publicIntakeUploadAuthorizations/grant-source-01',plan.intakePath],requestSha256:digest});journal.after(token,digest);
    state.modelPlan=plan;
  }
  state.journal=journal;
  const client={async request(raw){state.calls++;state.requests.push(raw);state.onProvider?.();if(state.rejectProvider)throw Error('PRIVATE_ACK_LOST');return {status:200,headers:[{name:'Location',value:uri}],data:{}};}};
  const storage={authClient:client,retryOptions:{autoRetry:false,maxRetries:0}};
  state.client=client;state.storage=storage;
  state.observe=(name,path,spec)=>{
    const plan=state.modelPlan??host.plan,authorizationId=spec.metadata.metadata.palUploadAuthorization;
    const raw={method:'POST',url:`https://storage.googleapis.com/upload/storage/v1/b/${name}/o`,params:{name:path,uploadType:'resumable',ifGenerationMatch:0},
      data:{cacheControl:spec.metadata.cacheControl,contentDisposition:spec.metadata.contentDisposition,metadata:{...spec.metadata.metadata}},
      headers:{'X-Upload-Content-Type':'application/pdf',Origin:'*','User-Agent':'observer-fixture','x-goog-api-client':`gl-node/22.23.2 gccl/8.4.0-cjs gccl-invocation-id/${invocation}`,'x-goog-gcs-idempotency-token':invocation},validateStatus:()=>true};
    state.raw=raw;
    const file={storage,bucket:{name,parent:storage},name:path,async createResumableUpload(){await client.request(raw);return [state.mismatch?'https://example.invalid/wrong-session':uri];}};
    const observer=createDocumentFlowJourneySessionObserverPreparation({plan,journal:state.journal,
      binding:state.binding??(state.modelPlan?{diagnostic:()=>({attached:true,active:false,preparing:false,unsafe:false,closed:false})}:host.binding),
      ledger:state.ledger??(state.modelPlan?{diagnostic:()=>({seeded:true,pending:0,busy:false,unsafe:false,closed:false})}:host.ledger),
      file,storage,authClient:client,authorizationId});
    state.observers.push(observer);return observer.run(spec);
  };
  host.f.storage.bucket=name=>({name,file:path=>({name:path,bucket:{name},createResumableUpload:spec=>state.observe(name,path,spec)})});
  return state;
}

test('journey actual issuer uses same grant journal and checked raw session hashes before provider dispatch',async()=>{
  const s=await journeyFixture();
  s.onProvider=()=>{
    const rows=s.host.lines.map(JSON.parse),planned=rows.filter(r=>r.kind==='PLANNED_OBJECT_SESSION_POST');
    assert.equal(planned.length,1);assert.equal(s.journal.diagnostic().pending,1);
    assert.equal(s.host.events.at(-1),'journal-fsync');
    assert.equal(planned[0].requestSha256,s.observers[0].diagnostic().association.requestSha256);
  };
  const result=await s.host.issue(),rows=s.host.lines.map(JSON.parse),observer=s.observers[0];
  assert.equal(result.uploadUrl,uri);assert.equal(s.calls,1);assert.equal(observer.diagnostic().modelCompleted,true);
  assert.equal(rows.filter(r=>r.kind==='PLANNED_JOURNEY_WRITE').length,1);
  assert.equal(rows.filter(r=>r.kind==='PLANNED_OBJECT_SESSION_POST').length,1);
  const response=rows.find(r=>r.kind==='OBSERVED_OBJECT_SESSION_POST');
  assert.equal(response.responseSha256,observer.diagnostic().association.responseSha256);
  assert.equal(response.generation,null);assert.equal(response.metageneration,null);
  assert.equal(rows.some(r=>r.kind?.includes('ISSUER_SESSION')||r.kind?.includes('SOURCE_PUT')),false);
  assert.equal(s.host.ledger.diagnostic().applicationWrites,2);assert.equal(s.journal.diagnostic().pending,0);
  for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(observer.diagnostic()[key],false);
  await s.host.ledger.validate();s.host.close();
});

test('journey genuine injected prewrite fsync failure denies File provider dispatch',async()=>{
  const s=await journeyFixture({modelJournal:true});s.failFsync=true;
  const spec=fixture({construct:false}).spec;
  const path=`quarantine/newHireIntakes/${s.modelPlan.intakeId}/payrollIdUploads/grant-source-01.pdf`;
  spec.metadata.metadata.palUploadAuthorization='grant-source-01';
  await assert.rejects(s.observe(s.modelPlan.sourceBucket,path,spec),denied);
  assert.equal(s.calls,0);assert.equal(s.journal.diagnostic().unsafe,true);assert.equal(s.observers[0].diagnostic().modelCompleted,false);
});

test('journey lost provider acknowledgement preserves pending session and never reports PUT or success',async()=>{
  const s=await journeyFixture();s.rejectProvider=true;
  await assert.rejects(s.host.issue());assert.equal(s.calls,1);assert.equal(s.observers[0].diagnostic().modelCompleted,false);
  assert.equal(s.journal.diagnostic().pending,1);
  const rows=s.host.lines.map(JSON.parse);assert.equal(rows.filter(r=>r.kind==='PLANNED_OBJECT_SESSION_POST').length,1);
  assert.equal(rows.some(r=>r.kind==='OBSERVED_OBJECT_SESSION_POST'||r.kind?.includes('SOURCE_PUT')),false);
});

test('journey mismatched File URI cannot settle checked response journal token',async()=>{
  const s=await journeyFixture();s.mismatch=true;
  await assert.rejects(s.host.issue());assert.equal(s.calls,1);assert.equal(s.journal.diagnostic().pending,1);
  assert.equal(s.observers[0].diagnostic().modelCompleted,false);
  assert.equal(s.host.lines.map(JSON.parse).some(r=>r.kind==='OBSERVED_OBJECT_SESSION_POST'),false);
});

test('journey closure during provider response cannot publish or settle a session',async()=>{
  const s=await journeyFixture();s.onProvider=()=>{s.observers[0].close();};
  await assert.rejects(s.host.issue());assert.equal(s.calls,1);assert.equal(s.journal.diagnostic().pending,1);
  assert.equal(s.observers[0].diagnostic().modelCompleted,false);
});

test('journey rechecks raw request after journal admission and denies mutation before provider',async()=>{
  const s=await journeyFixture(),original=s.journal;
  s.journal={...original,beforeObject(input){const token=original.beforeObject(input);s.raw.params.name='foreign-object';return token;}};
  await assert.rejects(s.host.issue());assert.equal(s.calls,0);assert.equal(original.diagnostic().pending,1);
  assert.equal(s.observers[0].diagnostic().modelCompleted,false);
});

test('journey rejects unknown busy or pending host health before File/provider dispatch',async()=>{
  for(const mode of ['binding-active','ledger-pending','ledger-unknown']){
    const s=await journeyFixture();
    if(mode==='binding-active')s.binding={diagnostic:()=>({...s.host.binding.diagnostic(),active:true})};
    else s.ledger={diagnostic:()=>mode==='ledger-unknown'?{}:{...s.host.ledger.diagnostic(),pending:1}};
    await assert.rejects(s.host.issue());assert.equal(s.calls,0);assert.equal(s.observers[0].diagnostic().modelCompleted,false);
    assert.equal(s.host.lines.map(JSON.parse).some(r=>r.kind==='PLANNED_OBJECT_SESSION_POST'),false);
  }
});

test('journey preparation lock denies reentrant diagnostic close before any session dispatch',async()=>{
  const s=await journeyFixture();let closed=false;
  s.binding={diagnostic(){if(s.observers.length&&!closed){closed=true;s.observers[0].close();}return s.host.binding.diagnostic();}};
  await assert.rejects(s.host.issue());assert.equal(s.calls,0);assert.equal(s.observers[0].diagnostic().modelCompleted,false);
});

test('journey session observation does not replace actual issuer post-await authority check',async()=>{
  const s=await journeyFixture();s.onProvider=()=>{
    const path='publicIntakeUploadAuthorizations/grant-source-01';s.host.records.set(path,{...s.host.records.get(path),state:'revoked'});
  };
  await assert.rejects(s.host.issue(),{code:'permission-denied'});
  assert.equal(s.calls,1);assert.equal(s.observers[0].diagnostic().modelCompleted,true,'session model succeeded, NOT issuer authority');
  assert.equal(s.host.lines.map(JSON.parse).filter(r=>r.kind==='OBSERVED_OBJECT_SESSION_POST').length,1);
  assert.equal(s.host.lines.map(JSON.parse).some(r=>r.kind?.includes('SOURCE_PUT')),false);
});

test('provider Promise constructor/then override cannot publish before genuine provider settlement',async()=>{
  const f=fixture({construct:false}),held=deferred();
  Object.defineProperty(held.promise,'constructor',{value:function ForeignPromise(){}});
  held.promise.then=resolve=>resolve(f.response);
  f.clientPrototype.request=function(){f.calls++;return held.promise;};
  f.observer=createDocumentFlowSessionObserverPreparation(f.options());
  await assert.rejects(f.observer.run(f.spec),denied);
  assert.equal(f.observer.diagnostic().modelCompleted,false);assert.equal(f.journal.diagnostic().pending,1);
  held.resolve(f.response);
});

test('File Promise constructor/then override cannot publish before genuine File settlement',async()=>{
  const f=fixture({construct:false}),held=deferred();
  Object.defineProperty(held.promise,'constructor',{value:function ForeignPromise(){}});
  f.filePrototype.createResumableUpload=function(){
    f.fileCalls++;const response=this.storage.authClient.request(f.raw());
    held.promise.then=(resolve,reject)=>Reflect.apply(Promise.prototype.then,response,[()=>resolve([uri]),reject]);
    return held.promise;
  };
  f.observer=createDocumentFlowSessionObserverPreparation(f.options());
  await assert.rejects(f.observer.run(f.spec),denied);
  assert.equal(f.observer.diagnostic().modelCompleted,false);assert.equal(f.journal.diagnostic().pending,1);
  held.resolve([uri]);
});
test('provider and File own constructor getters are denied without invocation',async()=>{
  for(const seam of ['provider','file']){
    const f=fixture({construct:false}),held=deferred();let getters=0;
    Object.defineProperty(held.promise,'constructor',{get(){getters++;throw Error('PRIVATE_CONSTRUCTOR');}});
    if(seam==='provider')f.clientPrototype.request=function(){f.calls++;return held.promise;};
    else f.filePrototype.createResumableUpload=function(){f.fileCalls++;return held.promise;};
    f.observer=createDocumentFlowSessionObserverPreparation(f.options());
    await assert.rejects(f.observer.run(f.spec),denied);assert.equal(getters,0);
    assert.equal(f.observer.diagnostic().modelCompleted,false);held.resolve(seam==='provider'?f.response:[uri]);
  }
});
test('ordinary provider and File promises ignore own then getters and preserve genuine settlement',async()=>{
  for(const seam of ['provider','file']){
    const f=fixture({construct:false});let getters=0;
    if(seam==='provider'){
      f.clientPrototype.request=function(){f.calls++;const response=Promise.resolve(f.response);
        Object.defineProperty(response,'then',{get(){getters++;throw Error('PRIVATE_THEN');}});return response;};
    }else{
      f.filePrototype.createResumableUpload=function(){
        f.fileCalls++;const response=this.storage.authClient.request(f.raw());
        const promise=Reflect.apply(Promise.prototype.then,response,[value=>{f.seenResponse=value;return f.result=[uri];}]);
        Object.defineProperty(promise,'then',{get(){getters++;throw Error('PRIVATE_THEN');}});return promise;
      };
    }
    f.observer=createDocumentFlowSessionObserverPreparation(f.options());
    assert.equal(await f.observer.run(f.spec),f.result);assert.equal(getters,0);assert.equal(f.observer.diagnostic().modelCompleted,true);
  }
});

test('real issuer journal precedes File and provider; original input, response and final array identities survive', async () => {
  for (const ownRequest of [false, true]) {
    const f = fixture({ownRequest}), oldRows = f.rows.length, result = await f.observer.run(f.spec);
    assert.equal(result, f.result); assert.equal(f.receiver, f.client); assert.equal(f.fileReceiver, f.file);
    assert.equal(f.rawObserved, f.sent); assert.equal(f.specObserved, f.spec); assert.equal(f.seenResponse, f.response);
    assert.equal(f.predicateCalls, 0); assert.equal(f.calls, 1); assert.equal(f.fileCalls, 1);
    assert.equal(f.events[f.events.indexOf('file') - 1], 'fsync'); assert.ok(f.events.indexOf('provider') > f.events.indexOf('file'));
    assert.equal(f.rows.length, oldRows + 2); assert.equal(f.rows.filter(row => row.includes('PLANNED_ISSUER_SESSION')).length, 1);
    assert.equal(f.rows.filter(row => row.includes('OBSERVED_ISSUER_SESSION')).length, 1);
    assert.equal(f.scope.diagnostic().phase, 'SESSION_RETURNED'); assert.equal(f.journal.diagnostic().pending, 0);
    assert.deepEqual(Object.getOwnPropertyDescriptor(f.client, 'request'), f.initialOwn);
    const d = flags(f); assert.equal(d.restoreAttempts, 1); assert.equal(d.restored, true); assert.equal(d.modelCompleted, true);
    f.observer.close(); f.observer.close(); assert.equal(f.events.includes('journal-close'), false, 'observer never owns journal close');
    f.scope.close(); assert.equal(f.events.filter(x => x === 'journal-close').length, 1);
  }
});

test('failed actual prewrite fsync prevents File/provider dispatch and never adds a second journal', async () => {
  const f = fixture(); f.failFsync = true; await assert.rejects(f.observer.run(f.spec), denied);
  assert.equal(f.calls, 0); assert.equal(f.fileCalls, 0); assert.equal(flags(f).restoreAttempts, 0);
  assert.equal(f.scope.diagnostic().unsafe, true); assert.equal(f.journal.diagnostic().unsafe, true);
  assert.equal(f.rows.filter(row => row.includes('PLANNED_ISSUER_SESSION')).length, 1);
  await assert.rejects(f.observer.run(f.spec), denied);
});

test('raw envelope additions or accessors deny before request forwarding; native predicate is never executed', async () => {
  for (const mode of ['extra', 'getter', 'predicate-getter']) {
    const f = fixture(); let calls = 0;
    f.beforeRequest = raw => {
      if (mode === 'extra') raw.retry = true;
      else Object.defineProperty(raw, mode === 'getter' ? 'url' : 'validateStatus', {enumerable: true, get() {calls++; return 'bad';}});
    };
    await assert.rejects(f.observer.run(f.spec), denied); assert.equal(calls, 0); assert.equal(f.calls, 0);
    assert.equal(flags(f).restored, true); assert.equal(f.journal.diagnostic().pending, 1);
  }
});

test('identity checks reject proxy prototypes without triggering traps and reject swapped client or retry configuration', () => {
  {const f = fixture({construct: false}); let calls = 0;
    Object.setPrototypeOf(f.client, new Proxy(f.clientPrototype, {getOwnPropertyDescriptor() {calls++; throw Error();}, getPrototypeOf() {calls++; throw Error();}}));
    assert.throws(() => createDocumentFlowSessionObserverPreparation(f.options()), denied); assert.equal(calls, 0); assert.equal(f.calls, 0);}
  for (const mutate of [f => {f.storage.authClient = {};}, f => {f.file.name += 'other';}, f => {f.storage.retryOptions.autoRetry = true;}, f => {f.file.generation = 1;}]) {
    const f = fixture({construct: false}); mutate(f); assert.throws(() => createDocumentFlowSessionObserverPreparation(f.options()), denied); assert.equal(f.calls, 0);
  }
  {const f = fixture({construct: false}); let calls = 0;
    Object.defineProperty(f.clientPrototype, 'request', {get() {calls++; return () => {};}});
    assert.throws(() => createDocumentFlowSessionObserverPreparation(f.options()), denied); assert.equal(calls, 0);}
});

test('foreign concurrent context cannot claim the pending invocation and no second provider call is made', async () => {
  const f = fixture(), begun = deferred(), hold = deferred(); f.clientImpl = async () => {begun.resolve(); return await hold.promise;};
  const running = f.observer.run(f.spec); await begun.promise;
  await assert.rejects(f.client.request(f.raw()), denied); hold.resolve(f.response); await assert.rejects(running, denied);
  assert.equal(f.calls, 1); assert.equal(flags(f).primary.code, 'FOREIGN_OR_CLOSED_INVOCATION'); assert.equal(f.observer.diagnostic().restored, true);
});

test('nested invocation and a second request are terminal even when the File swallows their error', async () => {
  for (const mode of ['nested', 'second']) {
    const f = fixture(); f.fileImpl = async () => {
      if (mode === 'nested') {await assert.rejects(f.observer.run(f.spec), denied); return [uri];}
      await f.client.request(f.raw()); await assert.rejects(f.client.request(f.raw()), denied); return [uri];
    };
    await assert.rejects(f.observer.run(f.spec), denied); assert.equal(f.calls, mode === 'nested' ? 0 : 1);
    assert.equal(flags(f).unsafe, true); assert.equal(f.journal.diagnostic().pending, 1);
  }
});

test('pending close does not cancel transport, publish a URL or claim closure before original completion', async () => {
  const f = fixture(), begun = deferred(), hold = deferred(); f.clientImpl = async () => {begun.resolve(); return await hold.promise;};
  const running = f.observer.run(f.spec); await begun.promise; f.observer.close(); f.observer.close();
  assert.equal(f.observer.diagnostic().pendingRequests, 1); assert.equal(f.observer.diagnostic().restoreAttempts, 0);
  hold.resolve(f.response); await assert.rejects(running, denied);
  assert.equal(flags(f).restored, true); assert.equal(f.observer.diagnostic().pendingRequests, 0); assert.equal(f.calls, 1);
  assert.equal(f.journal.diagnostic().pending, 1); assert.equal(f.rows.some(row => row.includes('OBSERVED_ISSUER_SESSION')), false);
});

test('File returning before its detached request settles remains uncertain; late completion gets no credit', async () => {
  const f = fixture(), hold = deferred(); f.clientImpl = async () => await hold.promise;
  f.fileImpl = async () => {f.detached = f.client.request(f.raw()); return [uri];};
  await assert.rejects(f.observer.run(f.spec), denied);
  assert.equal(f.observer.diagnostic().pendingRequests, 1); assert.equal(flags(f).restored, true);
  hold.resolve(f.response); await assert.rejects(f.detached, denied);
  assert.equal(f.observer.diagnostic().pendingRequests, 0); assert.equal(f.observer.diagnostic().responseCount, 0);
});

test('captured old guard denies late calls but fresh restored lookups are expressly uncontained', async () => {
  const f = fixture(); await f.observer.run(f.spec);
  await assert.rejects(f.guard.call(f.client, f.raw()), denied); assert.equal(f.calls, 1);
  assert.equal(await f.client.request(f.raw()), f.response); assert.equal(f.calls, 2, 'fake-only demonstration of the explicitly missing containment');
  assert.ok(flags(f).missing.includes('FRESH_METHOD_LOOKUPS_AFTER_RESTORATION_UNCONTAINED'));
});

test('original provider error remains private to File while primary and restoration collision are independently reported', async () => {
  const f = fixture(), original = Error('PRIVATE_PROVIDER_ERROR ' + uri), other = async () => f.response;
  f.clientImpl = async () => {Object.defineProperty(f.client, 'request', {value: other, configurable: true, enumerable: true, writable: true}); throw original;};
  await assert.rejects(f.observer.run(f.spec), denied); assert.equal(f.seenProviderError, original);
  const d = flags(f); assert.equal(d.primary.code, 'PROVIDER_REJECT'); assert.deepEqual(d.closureFailures, ['RESTORE_COLLISION']);
  assert.equal(d.restoreAttempts, 1); assert.equal(d.restored, false); assert.equal(f.client.request, other, 'never overwrite another actor replacement');
  f.observer.close(); assert.equal(f.observer.diagnostic().restoreAttempts, 1);
});

test('native-like accessor response, duplicate Location and altered returned array fail without publication', async () => {
  for (const mode of ['status-accessor', 'duplicate', 'mismatch', 'array-getter', 'no-request']) {
    const f = fixture(); let calls = 0;
    if (mode === 'status-accessor') Object.defineProperty(f.response, 'status', {enumerable: true, get() {calls++; return 200;}});
    if (mode === 'duplicate') f.response.headers.push({name: 'location', value: uri});
    if (mode === 'mismatch') f.fileImpl = async () => {await f.client.request(f.raw()); return [uri + 'wrong'];};
    if (mode === 'array-getter') f.fileImpl = async () => {await f.client.request(f.raw()); const result = [uri]; Object.defineProperty(result, '0', {get() {calls++; return uri;}}); return result;};
    if (mode === 'no-request') f.fileImpl = async () => [uri];
    await assert.rejects(f.observer.run(f.spec), denied); assert.equal(calls, 0); assert.equal(flags(f).modelCompleted, false);
    assert.equal(f.rows.some(row => row.includes('OBSERVED_ISSUER_SESSION')), false);
  }
});

test('scope revocation after response and reentrant close during final fsync prevent URL publication', async () => {
  for (const mode of ['revocation', 'final-fsync-close']) {
    const f = fixture();
    if (mode === 'revocation') f.afterResponse = () => {try {f.scope.fail();} catch {}};
    else f.onFsync = () => {if (f.rows.at(-1).includes('OBSERVED_ISSUER_SESSION')) f.observer.close();};
    await assert.rejects(f.observer.run(f.spec), denied); assert.equal(flags(f).modelCompleted, false);
    assert.equal(f.observer.diagnostic().restoreAttempts, 1); assert.equal(f.calls, 1);
  }
});

test('prototype replacement during an active window is detected without touching the replacement', async () => {
  const f = fixture(), replacement = {request: async () => f.response};
  f.fileImpl = async () => {Object.setPrototypeOf(f.client, replacement); return await f.client.request(f.raw());};
  await assert.rejects(f.observer.run(f.spec), denied); assert.equal(f.calls, 0);
  assert.equal(Object.getPrototypeOf(f.client), replacement); assert.equal(Object.hasOwn(f.client, 'request'), false);
  assert.deepEqual(flags(f).closureFailures, ['RESTORED_PROTOTYPE_DRIFT']);
});

test('a second observer cannot reserve the same fake client and non-Promise ports cannot hide unobserved completion', async () => {
  {const f = fixture(), other = fixture({construct: false}), started = deferred(), hold = deferred();
    f.clientImpl = async () => {started.resolve(); return await hold.promise;};
    const running = f.observer.run(f.spec); await started.promise;
    const second = createDocumentFlowSessionObserverPreparation({...other.options(), file: f.file, storage: f.storage, authClient: f.client});
    await assert.rejects(second.run(other.spec), denied); assert.equal(second.diagnostic().primary.code, 'CLIENT_ALREADY_RESERVED');
    hold.resolve(f.response); assert.equal(await running, f.result); assert.equal(f.calls, 1);}
  {const f = fixture({construct: false}); f.clientPrototype.request = function () {f.calls++; return f.response;};
    f.observer = createDocumentFlowSessionObserverPreparation(f.options()); await assert.rejects(f.observer.run(f.spec), denied);
    assert.equal(flags(f).primary.code, 'PROVIDER_NOT_PROMISE'); assert.equal(f.observer.diagnostic().restored, true);}
  {const f = fixture({construct: false}); f.filePrototype.createResumableUpload = function () {return [uri];};
    f.observer = createDocumentFlowSessionObserverPreparation(f.options()); await assert.rejects(f.observer.run(f.spec), denied);
    assert.equal(flags(f).primary.code, 'FILE_NOT_PROMISE'); assert.equal(f.calls, 0);}
});

test('request mutation during a health port is detected immediately before forwarding original identity', async () => {
  const f = fixture({construct: false}), real = f.scope; let diagnosticReads = 0;
  // This port facade invokes the real scope; only the explicitly injected
  // diagnostic side effect is synthetic. No production scope is modified.
  const facade = Object.freeze({beginSession: real.beginSession, sessionReturned: real.sessionReturned, fail: real.fail,
    diagnostic() {
      if (f.sent && ++diagnosticReads === 2) f.sent.params.ifGenerationMatch = 1;
      return real.diagnostic();
    }});
  f.observer = createDocumentFlowSessionObserverPreparation({...f.options(), issuerScope: facade});
  await assert.rejects(f.observer.run(f.spec), denied); assert.equal(f.calls, 0);
  assert.equal(flags(f).primary.code, 'REQUEST_CHANGED_BEFORE_FORWARD'); assert.equal(f.observer.diagnostic().restored, true);
});

test('captured function own call accessors are never evaluated on success or failure', async () => {
  for (const fail of [false, true]) {
    const f = fixture({construct: false}); let calls = 0;
    for (const fn of [f.clientPrototype.request, f.filePrototype.createResumableUpload, f.journal.diagnostic,
      f.scope.beginSession, f.scope.sessionReturned, f.scope.diagnostic, f.scope.fail]) {
      Object.defineProperty(fn, 'call', {get() {calls++; throw Error('PRIVATE_CALL_ACCESSOR');}});
    }
    f.observer = createDocumentFlowSessionObserverPreparation(f.options());
    if (fail) {f.clientImpl = async () => {throw Error('PRIVATE_PROVIDER');}; await assert.rejects(f.observer.run(f.spec), denied);}
    else assert.equal(await f.observer.run(f.spec), f.result);
    assert.equal(calls, 0); assert.equal(flags(f).restored, true);
  }
});

function secondObserver(first) {
  const fresh = fixture({construct: false});
  return {fresh, observer: createDocumentFlowSessionObserverPreparation({...fresh.options(), file: first.file, storage: first.storage, authClient: first.client})};
}
async function deniedReadmission(first) {
  const before = {file: first.fileCalls, provider: first.calls}, next = secondObserver(first);
  await assert.rejects(next.observer.run(next.fresh.spec), denied);
  assert.equal(next.observer.diagnostic().primary.code, 'CLIENT_FAILURE_LATCH');
  assert.equal(first.fileCalls, before.file); assert.equal(first.calls, before.provider);
}

test('detached uncertain request retains client reservation before and after late settlement', async () => {
  const f = fixture(), hold = deferred(); f.clientImpl = async () => await hold.promise;
  f.fileImpl = async () => {f.detached = f.client.request(f.raw()); return [uri];};
  await assert.rejects(f.observer.run(f.spec), denied);
  assert.equal(f.observer.diagnostic().pendingRequests, 1); assert.equal(f.observer.diagnostic().clientReservationRetained, true);
  await deniedReadmission(f); assert.equal(f.calls, 1);
  hold.resolve(f.response); await assert.rejects(f.detached, denied);
  assert.equal(f.observer.diagnostic().pendingRequests, 0); await deniedReadmission(f); assert.equal(f.calls, 1);
  f.observer.close(); await deniedReadmission(f); assert.equal(f.observer.diagnostic().clientReservationRetained, true);
});

test('settled provider failure and restoration collision cannot re-admit the same client', async () => {
  for (const collision of [false, true]) {
    const f = fixture(); f.clientImpl = async () => {
      if (collision) Object.defineProperty(f.client, 'request', {value: async () => f.response, configurable: true, writable: true});
      throw Error('PRIVATE_SETTLED_FAILURE');
    };
    await assert.rejects(f.observer.run(f.spec), denied);
    assert.equal(f.observer.diagnostic().pendingRequests, 0); assert.equal(flags(f).clientReservationRetained, true);
    await deniedReadmission(f); assert.equal(f.calls, 1); assert.equal(f.fileCalls, 1);
    assert.equal(f.observer.diagnostic().restored, !collision);
  }
});

test('final post-restoration validation retains reservation during reentry and after close or failed health', async () => {
  for (const mode of ['closed', 'throw', 'healthy-reentry']) {
    const f = fixture({construct: false}), real = f.scope; let nested = null, armed = true;
    const facade = Object.freeze({beginSession: real.beginSession, sessionReturned: real.sessionReturned, fail: real.fail,
      diagnostic() {
        if (armed && f.observer?.diagnostic().stage === 'RETURN') {
          armed = false; const next = secondObserver(f); nested = next.observer.run(next.fresh.spec);
          // Consume immediately; inspect the exact rejection below.
          nested.catch(() => {});
          if (mode === 'closed') f.observer.close();
          if (mode === 'throw') throw Error('PRIVATE_FINAL_HEALTH_FAILURE');
        }
        return real.diagnostic();
      }});
    f.observer = createDocumentFlowSessionObserverPreparation({...f.options(), issuerScope: facade});
    if (mode === 'healthy-reentry') {
      assert.equal(await f.observer.run(f.spec), f.result); assert.equal(flags(f).clientReservationRetained, false);
    } else {
      await assert.rejects(f.observer.run(f.spec), denied); assert.equal(flags(f).clientReservationRetained, true);
      await deniedReadmission(f);
    }
    await assert.rejects(nested, denied); assert.equal(f.calls, 1); assert.equal(f.fileCalls, 1);
  }
});

test('late captured guard after successful publication poisons future observer readmission', async () => {
  const f = fixture(); await f.observer.run(f.spec); assert.equal(f.observer.diagnostic().clientReservationRetained, false);
  await assert.rejects(f.guard.call(f.client, f.raw()), denied);
  assert.equal(flags(f).clientReservationRetained, true); await deniedReadmission(f); assert.equal(f.calls, 1);
});

test('predecessor late guard failure invalidates an in-flight successor and every later admission', async () => {
  const f = fixture(); await f.observer.run(f.spec); const oldGuard = f.guard;
  const second = secondObserver(f), begun = deferred(), hold = deferred();
  f.clientImpl = async () => {begun.resolve(); return await hold.promise;};
  const running = second.observer.run(second.fresh.spec); await begun.promise;
  await assert.rejects(oldGuard.call(f.client, f.raw()), denied);
  assert.equal(f.observer.diagnostic().clientFailureLatched, true);
  hold.resolve(f.response); await assert.rejects(running, denied);
  assert.equal(second.observer.diagnostic().modelCompleted, false); assert.equal(second.observer.diagnostic().clientFailureLatched, true);
  await deniedReadmission(f); assert.equal(f.calls, 2); assert.equal(f.fileCalls, 2);
});

test('predecessor poison arriving during successor final diagnostic cannot be erased by success release', async () => {
  const f = fixture(); await f.observer.run(f.spec); const oldGuard = f.guard;
  const fresh = fixture({construct: false}), real = fresh.scope; let second, late = null, armed = true, finalJournalReads = 0;
  const facade = Object.freeze({beginSession: real.beginSession, sessionReturned: real.sessionReturned, fail: real.fail,
    diagnostic() {
      if (armed && second?.diagnostic().stage === 'RETURN') {
        armed = false; late = oldGuard.call(f.client, f.raw()); late.catch(() => {});
      }
      return real.diagnostic();
    }});
  const journal = Object.freeze({diagnostic() {if (second?.diagnostic().stage === 'RETURN') finalJournalReads++; return fresh.journal.diagnostic();}});
  second = createDocumentFlowSessionObserverPreparation({...fresh.options(), issuerScope: facade, journal, file: f.file, storage: f.storage, authClient: f.client});
  await assert.rejects(second.run(fresh.spec), denied); await assert.rejects(late, denied);
  assert.equal(second.diagnostic().clientFailureLatched, true); assert.equal(second.diagnostic().modelCompleted, false);
  assert.equal(finalJournalReads, 0, 'stop before invoking another port once predecessor failure is observed');
  await deniedReadmission(f); assert.equal(f.calls, 2); assert.equal(f.fileCalls, 2);
});
