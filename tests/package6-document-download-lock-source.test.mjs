// Actual inactive complete host; injected memory only, not native conflict proof.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import {buildDocumentApprovalStatusSource} from '../tools/package6-document-approval-status-source.mjs';
import {buildDocumentDownloadLockSource} from '../tools/package6-document-download-lock-source.mjs';
import {loadDocumentHost,createDocumentServerFixture} from './helpers/package6-document-server-fixture.mjs';
import {createDocumentReviewFixture} from './helpers/package6-document-review-fixture.mjs';
const bundle=buildDocumentDownloadLockSource(),prefix='sensitiveDownloadApprovals/';
const sha=value=>createHash('sha256').update(value).digest('hex');
const purpose='Synthetic concurrent download lock verification';
function fixture(){
  let f,sequence=0,onSign=async()=>{},afterConsume=()=>{},failure=null,queryPatch=()=>{},txReturn=value=>value;
  const versions=new Map(),attempts=[],commits=[],proofs=new WeakMap();
  const bump=path=>{const t=new f.options.Timestamp(1700000000000);t.nanoseconds=++sequence;versions.set(path,t);return t;};
  f=createDocumentReviewFixture({writeObserver:{before(changes){
    for(const change of changes){const reads=proofs.get(change.value);if(!reads)continue;
      attempts.push({path:change.path,reads});
      for(const [path,version]of reads){const actual=versions.get(path);if(!actual||actual.seconds!==version.seconds||actual.nanoseconds!==version.nanoseconds)throw Error('PRIVATE transaction conflict');}
      if(failure==='before')throw Error('PRIVATE before commit');
    }
  },after(_receipt,changes){for(const c of changes){bump(c.path);if(proofs.has(c.value)){commits.push(c.path);afterConsume();if(failure==='after')throw Error('PRIVATE lost acknowledgement');}}}}});
  const transact=f.db.runTransaction;
  f.db.runTransaction=async(callback,options)=>{
    if(options===undefined)return transact(callback);
    assert.deepEqual(options,{maxAttempts:1});const reads=new Map();
    const result=await transact(async tx=>callback({...tx,async get(ref){const snap=await tx.get(ref),row=snap.data(),version=versions.get(ref.path);reads.set(ref.path,version);return {...snap,updateTime:version,data:()=>row&&{...row}};},
      update(ref,value){proofs.set(value,new Map(reads));tx.update(ref,value);}}));
    return txReturn(result);
  };
  const collection=f.db.collection.bind(f.db);
  function wrapRef(ref){return {...ref,async get(){const snap=await ref.get(),row=snap.data();return {...snap,ref,updateTime:versions.get(ref.path),data:()=>row&&{...row}};},
    async update(value){
      if(!ref.path.startsWith(prefix))return ref.update(value);
      assert.fail('Approval consumption must use the existing transaction pathway');
    }};}
  function wrapQuery(raw){return {...raw,where(...args){return wrapQuery(raw.where(...args));},limit(...args){return wrapQuery(raw.limit(...args));},async get(){
    const snap=await raw.get();return {docs:snap.docs.map(doc=>{const row={...doc.data()},next={...doc,ref:wrapRef(doc.ref),updateTime:versions.get(doc.ref.path),data:()=>row};queryPatch(next,row);return next;})};
  }};}
  f.db.collection=name=>{const raw=collection(name);return {...wrapQuery(raw),doc:id=>wrapRef(raw.doc(id))};};
  const bucket=f.storage.bucket.bind(f.storage);
  f.storage.bucket=name=>{const raw=bucket(name);return {...raw,file:(path,options)=>{const file=raw.file(path,options);return {...file,async getSignedUrl(spec){const result=await file.getSignedUrl(spec);await onSign();return result;}};}};};
  f.routes=loadDocumentHost(bundle)(f.options);
  const request=path=>f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:{intakeId:f.intakeId,path,purpose}});
  return {...f,publicRequest:f.request,versions,attempts,commits,bump,request,onSign:fn=>onSign=fn,afterConsume:fn=>afterConsume=fn,txReturn:fn=>txReturn=fn,failure:value=>failure=value,queryPatch:fn=>queryPatch=fn};
}
async function ready(){
  const f=fixture(),grant=await f.routes.createPublicIntakeUploadV2({data:{...f.publicRequest.data,folder:'payrollIdUploads',name:'synthetic.pdf',type:'Social Security Card',contentType:'application/pdf',size:9}});
  await f.put(grant.uploadUrl,Buffer.from('%PDF-test'),'application/pdf');
  await f.routes.finalizePublicIntakeUploadV2({data:{...f.publicRequest.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}});
  await f.scan(grant.authorizationId);
  const pending=await f.request(grant.path);await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}});
  return {f,grant,approvalId:pending.approvalId,approvalPath:prefix+pending.approvalId,objects:f.objectEntries(),before:f.mutations.length};
}
const denied=promise=>assert.rejects(promise,error=>error.code==='permission-denied'&&!/PRIVATE|https:\/\//.test(error.message));
function preserved(x){assert.deepEqual(x.f.objectEntries(),x.objects);assert.equal(x.f.counts().puts,1);assert.equal(x.f.counts().copies,1);assert.equal(x.f.counts().deleteAttempts,0);assert.equal(x.f.reviewCounts().approvals,1);}
const status=x=>x.f.routes.inspectSensitiveDownloadApprovalV1({auth:x.f.reviewerAuth(),data:{approvalId:x.approvalId,intakeId:x.f.intakeId,path:x.grant.path,purpose}});

test('inactive successor preserves routes, recovery contract and every unrelated predecessor byte',async()=>{
  const prior=buildDocumentApprovalStatusSource();assert.equal(sha(JSON.stringify(prior)),bundle.manifest.priorBundleSha256);
  for(const [name,source]of Object.entries(prior.files))if(name!==prior.manifest.entry&&name!=='functions-public-intake/sensitive-vault-routes-candidate.js')assert.equal(bundle.files[name],source);
  assert.match(bundle.files[bundle.manifest.entry],/options===undefined\?undefined:\{maxAttempts:1\}/);assert.deepEqual(bundle.manifest.routes,prior.manifest.routes);
  assert.equal(bundle.manifest.files.length,45);assert.equal(bundle.manifest.routes.length,13);
  for(const row of bundle.manifest.files)assert.equal(sha(bundle.files[row.path]),row.sha256);
  assert.equal(bundle.manifest.executionReady,false);assert.equal(bundle.manifest.consumption.usesExistingTransactionCapture,true);assert.equal(bundle.manifest.consumption.maxAttempts,1);
  assert.throws(()=>buildDocumentDownloadLockSource(()=>({...prior,changed:true})),/SOURCE_DENIED/);
  const f=createDocumentServerFixture(),routes=loadDocumentHost(bundle)(f.options);let touched=0;
  await assert.rejects(routes.requestSensitiveIntakeDownloadV1({get auth(){touched++;throw Error('PRIVATE');}}),{code:'failed-precondition'});
  assert.equal(touched,0);assert.equal(f.calls.length,0);
});
test('current exact approval consumes in one transaction with nanosecond version; explicit recovery proves state only',async()=>{
  const x=await ready(),version=x.f.versions.get(x.approvalPath),reply=await x.f.request(x.grant.path);
  assert.equal(reply.status,'authorized');assert.equal(x.f.commits.length,1);assert.equal(x.f.attempts[0].reads.get(x.approvalPath),version);
  assert.deepEqual([...x.f.attempts[0].reads.keys()],[x.approvalPath,'sensitiveIntakeVaults/'+x.f.intakeId]);
  assert.equal(x.f.mutations.length-x.before,3);preserved(x);
  assert.deepEqual(await status(x),{status:'observed',approvalId:x.approvalId,state:'consumed',downloadAuthorized:false,deliveryConfirmed:false});
  assert.equal(x.f.mutations.length-x.before,5);assert.equal(x.f.reviewCounts().downloads,1);
});
test('two synchronized callers may sign internally but exactly one releases a URL or consumes the approval',async()=>{
  const x=await ready();let arrived=0,release;const both=new Promise(resolve=>release=resolve);
  x.f.onSign(async()=>{if(++arrived===2)release();await both;});
  const replies=await Promise.allSettled([x.f.request(x.grant.path),x.f.request(x.grant.path)]);
  assert.equal(replies.filter(r=>r.status==='fulfilled'&&r.value.status==='authorized').length,1);
  const rejected=replies.find(r=>r.status==='rejected');assert.equal(rejected.reason.code,'permission-denied');assert.doesNotMatch(rejected.reason.message,/PRIVATE|https:\/\//);
  assert.ok(x.f.attempts.length>=1&&x.f.attempts.length<=2);assert.equal(x.f.commits.length,1);assert.equal(x.f.reviewCounts().downloads,2);
  assert.equal(x.f.mutations.length-x.before,5);assert.equal(x.f.rows.get(x.approvalPath).state,'consumed');preserved(x);
});
test('one-nanosecond approval version change after signing denies release without consuming or retrying',async()=>{
  const x=await ready(),before=x.f.versions.get(x.approvalPath);
  x.f.onSign(()=>x.f.bump(x.approvalPath));await denied(x.f.request(x.grant.path));
  assert.equal(x.f.versions.get(x.approvalPath).seconds,before.seconds);assert.notEqual(x.f.versions.get(x.approvalPath).nanoseconds,before.nanoseconds);
  assert.equal(x.f.attempts.length,0);assert.equal(x.f.commits.length,0);assert.equal(x.f.rows.get(x.approvalPath).state,'approved');preserved(x);
});
test('expiry during signing or after acknowledged consume withholds the URL and never resends',async()=>{
  const realNow=Date.now;
  for(const after of [false,true]){const x=await ready(),expires=x.f.rows.get(x.approvalPath).expiresAt.toMillis();
    if(!after)x.f.onSign(()=>{Date.now=()=>expires;});
    else x.f.afterConsume(()=>{Date.now=()=>expires;});
    try{await denied(x.f.request(x.grant.path));}finally{Date.now=realNow;}
    assert.equal(x.f.commits.length,after?1:0);assert.equal(x.f.rows.get(x.approvalPath).state,after?'consumed':'approved');preserved(x);
  }
});
test('authority revoked while signing cannot consume or release the approval',async()=>{
  const x=await ready();x.f.onSign(()=>{x.f.users.get(x.f.identity.uid).disabled=true;});
  await denied(x.f.request(x.grant.path));assert.equal(x.f.attempts.length,0);assert.equal(x.f.commits.length,0);preserved(x);
});
test('a vault locked again during signing denies the final transaction and releases no link',async()=>{
  const x=await ready();x.f.onSign(()=>{const path='sensitiveIntakeVaults/'+x.f.intakeId;x.f.rows.get(path).payrollIdFiles[0].malwareScanStatus='infected';x.f.bump(path);});
  await denied(x.f.request(x.grant.path));assert.equal(x.f.attempts.length,0);assert.equal(x.f.commits.length,0);preserved(x);
});
test('an unexpected transaction return after commit withholds the link; recovery still reports consumed',async()=>{
  const x=await ready();x.f.txReturn(()=>undefined);await denied(x.f.request(x.grant.path));
  assert.equal(x.f.commits.length,1);assert.equal((await status(x)).state,'consumed');preserved(x);
});
for(const phase of ['before','after'])test(`conditional consume ${phase}-commit failure retains uncertain outcome for explicit status without another download`,async()=>{
  const x=await ready();x.f.failure(phase);await denied(x.f.request(x.grant.path));
  assert.equal(x.f.attempts.length,1);assert.equal(x.f.commits.length,phase==='before'?0:1);
  const observed=await status(x);assert.equal(observed.state,phase==='before'?'approved':'consumed');assert.equal(observed.downloadAuthorized,false);assert.equal(observed.deliveryConfirmed,false);
  assert.equal(x.f.reviewCounts().downloads,1);preserved(x);
});
test('missing native version, wrong reference, self-approval and wrong binding fail before signing',async()=>{
  for(const change of [d=>{delete d.updateTime;},d=>{d.ref={...d.ref,path:'sensitiveDownloadApprovals/wrong'};},(_d,r)=>{r.approverUid=r.requesterUid;},(_d,r)=>{r.intakeId='wrong';}]){
    const x=await ready();x.f.queryPatch(change);await denied(x.f.request(x.grant.path));assert.equal(x.f.reviewCounts().downloads,0);assert.equal(x.f.attempts.length,0);preserved(x);
  }
});

test('complete successor reuses the real transaction capture, journal and ledger with the unchanged 31-write budget',async()=>{
  // Reuse only the exact existing fixture construction and journey function;
  // do not run its old tests or import any SDK. The old plan supplies MODEL
  // bounds only. It is not a native execution plan for this changed host.
  const parent=new URL('./package6-document-flow-runtime-firestore-factory-source.test.mjs',import.meta.url);
  const text=fs.readFileSync(parent,'utf8');assert.equal(sha(text),'ead1f07585fc7032c855fb0a6266833ec3ce41273c2c0b9573c28fe108336413');
  const boundary=text.indexOf("test('retained native query/docs/ref source pins match without imports'");assert.ok(boundary>0);
  let prefixText=text.slice(0,boundary).replaceAll('import.meta.url',JSON.stringify(parent.href));
  const marker="const {createDocumentHookHostFixture:fixture}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));";
  assert.equal(prefixText.split(marker).length,2);
  prefixText=prefixText.replace(marker,()=>`
source=once(source,'    get ref(){return this._ref;}','    get updateTime(){return versions.get(this._p);}'+'\\n    get ref(){return this._ref;}');
source=once(source,'const built=buildDocumentInitiationSource();',"const {buildDocumentDownloadLockSource}=await load('tools/package6-document-download-lock-source.mjs');const built=buildDocumentDownloadLockSource();");
${marker}`);
  const {fixture,journey}=await import('data:text/javascript;base64,'+Buffer.from(prefixText+'\nexport {fixture,journey};').toString('base64'));
  const x=await fixture();assert.equal(sha(JSON.stringify(x.built)),sha(JSON.stringify(bundle)));
  const pending=await journey(x);await x.ledger.validate();
  assert.deepEqual(Object.fromEntries(['applicationWrites','trackedPaths','auditPaths','pending','unsafe'].map(k=>[k,x.ledger.diagnostic()[k]])),{applicationWrites:31,trackedPaths:13,auditPaths:8,pending:0,unsafe:false});
  assert.equal(x.factory.diagnostic().adds,1);assert.equal(x.factory.diagnostic().updates,0,'unconditional direct update hook is no longer used');
  assert.equal(x.transactions.at(-1).reads,2);assert.equal(x.journal.diagnostic().plannedWrites,31);
  assert.equal(x.records.get(prefix+pending.approvalId).state,'consumed');assert.equal(x.f.objectEntries().length,2);
  assert.equal(x.scope.nativeQualified,false);assert.equal(x.scope.executionReady,false);x.close();
  assert.equal(x.entry.diagnostic().restored,true);assert.equal(x.binding.diagnostic().closed,true);assert.equal(x.journal.diagnostic().closed,true);
});
