// Synthetic ports only. Native-shaped receipts below are MODELS, not evidence
// of a real SDK, Firestore transaction, journal fsync or ownership/cleanup.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual,types} from 'node:util';
import {buildDocumentFlowLedgerAdaptationSource} from '../tools/package6-document-flow-runtime-ledger-adaptation.mjs';
const root=process.env.PAL_REPO_ROOT??fileURLToPath(new URL('..',import.meta.url));
const load=name=>import(pathToFileURL(path.join(root,name)));
const {prepareDocumentFlowJourneyPlan,prepareDocumentFlowRuntimePlan,requireDocumentFlowJourneyPlan,exactDocumentFlowRecord}=await load('tools/package6-document-flow-runtime-plan.mjs');
const {planUploadFlowExpectedRecord}=await load('tools/package6-upload-flow-runtime-plan.mjs');
const {createDocumentFlowJourneyJournal}=await load('tools/package6-document-flow-runtime-journal.mjs');
const {createDocumentReviewFixture}=await load('tests/helpers/package6-document-review-fixture.mjs');
const {loadDocumentHost}=await load('tests/helpers/package6-document-server-fixture.mjs');
const {buildDocumentInitiationSource}=await load('tools/package6-document-initiation-source.mjs');
const base=fs.readFileSync(path.join(root,'tests/security-emulator/package6-payroll-runtime-fixture.mjs'));
const built=buildDocumentFlowLedgerAdaptationSource(()=>base);
const createLedger=new Function('assert','isDeepStrictEqual','types','requireDocumentFlowJourneyPlan','exactDocumentFlowRecord','planUploadFlowExpectedRecord',
  built.source.replace(/^import .*;\n/gm,'').replace(/^export /gm,'')+'\nreturn createDocumentFlowRuntimeLedger;')
  (assert,isDeepStrictEqual,types,requireDocumentFlowJourneyPlan,exactDocumentFlowRecord,planUploadFlowExpectedRecord);
const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const settings={owner:'p6document-'+'d'.repeat(32),sourceBucket:'synthetic-source-bucket',scanBucket:'synthetic-scan-bucket'};

async function fixture({receiptChange,readChange}={}){
  const plan=prepareDocumentFlowJourneyPlan(settings),f=createDocumentReviewFixture({intakeId:plan.intakeId});
  const Stamp=f.options.Timestamp,SERVER=Object.freeze({modelServerTime:true}),DELETE=Object.freeze({modelDelete:true});
  const versions=new Map(),records=f.rows,lines=[],history=[],events=[];
  const intake=records.get(plan.intakePath);records.delete(plan.intakePath);records.delete(plan.vaultPath);
  let revision=0,approvalSequence=0,changedReceipt=receiptChange,changedRead=readChange,reads=0;
  // Synthetic monotonic native-shaped time, independent of a wall-clock tick.
  const epoch=Date.now();
  const time=()=>{const stamp=Stamp.fromMillis(epoch);stamp.nanoseconds+=++revision;return stamp;};
  const journal=createDocumentFlowJourneyJournal(plan,{
    openSync(){return 7;},writeSync(fd,b){assert.equal(fd,7);lines.push(b.toString());events.push('journal-write');return b.length;},
    fsyncSync(){events.push('journal-fsync');},closeSync(){}
  });
  function snapshot(p){reads++;const data=records.get(p);return {exists:records.has(p),id:p.split('/').at(-1),ref:ref(p),
    data:()=>changedRead?changedRead(data,p):data,updateTime:versions.get(p)};}
  function resolve(value,field,transforms,stamp){
    if(value===SERVER){transforms.push({field,kind:'serverTime',value:stamp});return stamp;}
    if(value instanceof Stamp)return value;
    if(Array.isArray(value))return value.map((v,i)=>resolve(v,field+'.'+i,transforms,stamp));
    if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,resolve(v,field?field+'.'+k:k,transforms,stamp)]));
    return value;
  }
  async function commit(changes,kind='JOURNEY'){
    if(!changes.length)return;
    const token=ledger.begin({kind,writes:changes});
    const journalToken=kind==='JOURNEY'?journal.before({kind:'JOURNEY_WRITE',paths:changes.map(row=>row.path),requestSha256:hash({modelOnly:true,changes})}):null;
    if(journalToken)assert.equal(events.at(-1),'journal-fsync');events.push('model-dispatch');
    const stamp=time(),receipt={commitTime:stamp,writes:[]};
    for(const {kind:operation,path:p,value,merge} of changes){
      if(operation==='create')assert.equal(records.has(p),false);
      if(operation==='update')assert.equal(records.has(p),true);
      const transforms=[],out=operation==='update'||merge?{...(records.get(p)??{})}:{};
      for(const [key,item]of Object.entries(value)){if(item===DELETE)delete out[key];else out[key]=resolve(item,key,transforms,stamp);}
      records.set(p,out);versions.set(p,stamp);receipt.writes.push({path:p,updateTime:stamp,transforms});
    }
    history.push({kind,changes,receipt});
    if(journalToken)journal.after(journalToken,hash({modelOnly:true,receipt}));
    await ledger.observe(token,changedReceipt?changedReceipt(receipt,changes):receipt);
  }
  const normalized=(kind,r,value,options)=>({kind,path:r.path,value,merge:options?.merge===true});
  const nativeUpdateResult=Object.freeze({modelNativeUpdateResult:true});
  function ref(p){return Object.freeze({path:p,id:p.split('/').at(-1),get:async()=>snapshot(p),
    update:async value=>{await commit([normalized('update',{path:p},value)]);return nativeUpdateResult;}});}
  function collection(name){
    const query=(filters=[],limit=25)=>({where(field,op,value){assert.equal(op,'==');return query([...filters,[field,value]],limit);},limit:n=>query(filters,n),
      async get(){return {docs:[...records].filter(([p,row])=>p.startsWith(name+'/')&&filters.every(([k,v])=>row[k]===v)).slice(0,limit).map(([p])=>snapshot(p))};}});
    return {...query(),doc:id=>ref(name+'/'+(id??'grant-source-01')),async add(value){
      assert.equal(name,'sensitiveDownloadApprovals');const native=ref(name+'/approval-model-'+(++approvalSequence));
      await commit([normalized('create',native,value)]);return native;
    }};
  }
  const db={projectId:plan.project,doc:ref,collection,runTransaction:async(callback,options)=>{
    const changes=[];let writing=false;
    const stage=(kind,r,value,options)=>{writing=true;changes.push(normalized(kind,r,value,options));};
    const result=await callback({get:async r=>{assert.equal(writing,false);return snapshot(r.path);},
      create:(r,v)=>stage('create',r,v),set:(r,v,o)=>stage('set',r,v,o),update:(r,v)=>stage('update',r,v)});
    await commit(changes);return result;
  }};
  const ledger=createLedger({plan,db,isServerTimestamp:v=>v===SERVER,isTimestamp:v=>v instanceof Stamp,
    readTimestamp:v=>({seconds:v.seconds,nanoseconds:v.nanoseconds}),isDelete:v=>v===DELETE,earliestMillis:Date.now()-10000});
  await commit([{kind:'create',path:plan.intakePath,value:intake,merge:false}],'INTAKE_SEED');
  f.options.getFirestore=()=>db;f.options.FieldValue={serverTimestamp:()=>SERVER,delete:()=>DELETE};
  f.routes=loadDocumentHost(buildDocumentInitiationSource())(f.options);
  // f.scan closes over its original route; use its exact request contract below
  // against the host rebuilt with the strict ledger-wrapped modeled DB.
  const scan=async authorizationId=>{
    const grant=records.get('publicIntakeUploadAuthorizations/'+authorizationId);let reply;
    await f.routes.recordInitialScanResultV1({method:'POST',rawHeaders:['Authorization','Bearer c3ludGhldGlj.aGVhZGVy.c2lnbmF0dXJl'],
      body:{result:'clean',authorizationId,intakeId:plan.intakeId,folder:'payrollIdUploads',scanObjectPath:grant.scanObjectPath,scanObjectGeneration:grant.scanObjectGeneration,
        sha256:grant.objectIdentity.sha256,clamVersion:'synthetic only',scannedAt:new Date().toISOString(),originalIdentity:grant.objectIdentity}},
      {status:code=>({json:body=>{reply={code,body};return reply;}})});return reply;
  };
  const issue=()=>f.routes.createPublicIntakeUploadV2({data:{...f.request.data,folder:'payrollIdUploads',name:plan.file.name,type:plan.file.label,contentType:plan.file.contentType,size:plan.file.size}});
  return {plan,f,db,ledger,journal,records,versions,history,lines,events,commit,issue,scan,SERVER,DELETE,Stamp,nativeUpdateResult,
    setReceipt:fn=>changedReceipt=fn,setRead:fn=>changedRead=fn,reads:()=>reads};
}

test('pinned adaptation retains reviewed binder and exposes no execution or cleanup authority',()=>{
  assert.equal(built.manifest.baseSha256,'e43a1ca4c3c6bf3b76c032daf7d0c759f588d0e01c5ef5e56b734cdecf1a8525');
  assert.equal(built.manifest.maxDocumentPaths,13);assert.equal(built.manifest.maxApplicationWrites,31);
  assert.equal(built.manifest.maxAuditPaths,8);assert.equal(built.manifest.maxCommitWrites,3);
  for(const key of ['executionReady','nativeQualified','ownershipCredit','cleanupReady'])assert.equal(built.manifest[key],false);
  assert.throws(()=>buildDocumentFlowLedgerAdaptationSource(()=>Buffer.from('changed')));
  const changed=Buffer.from(base);changed[0]^=1;assert.throws(()=>buildDocumentFlowLedgerAdaptationSource(()=>changed));
  assert.match(built.source,/TRANSFORM_RESULT/);assert.match(built.source,/WRITE_VERSION/);
  assert.equal(/cleanupOwnedManifest|async cleanup|\.doc\([^)]*\)\.delete/.test(built.source),false);
});

test('actual current 44-file host completes 31 writes and 13 paths including direct approval create and consume',async()=>{
  const x=await fixture(),{f,plan,ledger}=x,grant=await x.issue();
  await f.put(grant.uploadUrl,Buffer.from('%PDF-test'),'application/pdf');
  const finish={data:{...f.request.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}};
  await f.routes.finalizePublicIntakeUploadV2(finish);
  const replayBefore=ledger.diagnostic().applicationWrites;assert.equal((await f.routes.finalizePublicIntakeUploadV2(finish)).replayed,true);
  assert.equal(ledger.diagnostic().applicationWrites,replayBefore);
  const purpose='Synthetic payroll identity review';
  const status=()=>f.routes.getSensitiveIntakeVaultV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,purpose}});
  const queue=()=>f.routes.listSensitiveVaultApprovalsV1({auth:f.adminAuth(),data:{purpose}});
  const request=()=>f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,path:grant.path,purpose}});
  await status();assert.equal((await x.scan(grant.authorizationId)).code,200);await status();
  const pending=await request();assert.equal(pending.status,'approval-required');await queue();
  await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}});
  await queue();await status();assert.equal((await request()).status,'authorized');
  await ledger.validate();
  assert.deepEqual(Object.fromEntries(['seedWrites','applicationWrites','operations','trackedPaths','auditPaths','pending','unsafe'].map(key=>[key,ledger.diagnostic()[key]])),
    {seedWrites:1,applicationWrites:31,operations:16,trackedPaths:13,auditPaths:8,pending:0,unsafe:false});
  const approvalPath='sensitiveDownloadApprovals/'+pending.approvalId;
  assert.deepEqual(x.history.flatMap(row=>row.changes).filter(row=>row.path===approvalPath).map(row=>row.kind),['create','update','update']);
  assert.equal(x.journal.diagnostic().plannedWrites,31);assert.equal(x.journal.diagnostic().pending,0);
  assert.equal(f.counts().deleteAttempts,0);assert.equal(typeof ledger.cleanup,'undefined');
  for(const key of ['executionReady','nativeQualified','ownershipCredit','cleanupReady'])assert.equal(ledger.diagnostic()[key],false);
  for(const secret of [grant.grantToken,grant.uploadUrl,purpose])assert.equal(x.lines.join('').includes(secret),false);
  ledger.close();x.journal.close();
});

test('top-level merge/delete and exact literal timestamps retain prior content and native return',async()=>{
  const x=await fixture(),p=x.plan.intakePath,literal=x.Stamp.fromMillis(Date.now());
  await x.commit([{kind:'set',path:p,value:{marker:'keep',expires:literal,removeMe:'remove'},merge:true}]);
  const result=await x.db.doc(p).update({removeMe:x.DELETE,changed:x.SERVER});
  assert.equal(result,x.nativeUpdateResult);assert.equal(x.records.get(p).marker,'keep');assert.equal(Object.hasOwn(x.records.get(p),'removeMe'),false);
  await x.ledger.validate();assert.equal(x.ledger.diagnostic().applicationWrites,2);
});

test('snapshot protects intended values and Timestamp nanoseconds from mutation after planning',async()=>{
  const x=await fixture(),p=x.plan.intakePath,value={marker:'original',literal:x.Stamp.fromMillis(Date.now())};
  const token=x.ledger.begin({kind:'JOURNEY',writes:[{kind:'update',path:p,value,merge:false}]});
  value.marker='changed';value.literal.nanoseconds++;
  const version=x.Stamp.fromMillis(Date.now()+1);x.records.set(p,{...x.records.get(p),...value});x.versions.set(p,version);
  await assert.rejects(x.ledger.observe(token,{commitTime:version,writes:[{path:p,updateTime:version,transforms:[]}]}));
  assert.equal(x.ledger.diagnostic().unsafe,true);assert.equal(x.ledger.diagnostic().pending,1);
});

for(const [name,change]of [
  ['wrong receipt path',r=>({...r,writes:r.writes.map(w=>({...w,path:'newHireIntakes/another-owner'}))})],
  ['missing receipt',()=>null],
  ['extra receipt write',r=>({...r,writes:[...r.writes,...r.writes]})],
  ['missing server transform',r=>({...r,writes:r.writes.map(w=>({...w,transforms:[]}))})],
  ['unknown increment transform',r=>({...r,writes:r.writes.map(w=>({...w,transforms:[{field:'mark',kind:'increment',value:1}]}))})],
  ['nanosecond version mismatch',r=>({...r,writes:r.writes.map(w=>({...w,updateTime:Object.assign(Object.create(Object.getPrototypeOf(w.updateTime)),w.updateTime,{nanoseconds:w.updateTime.nanoseconds+1})}))})],
])test(name+' poisons without retry or bound-write credit',async()=>{
  const x=await fixture();x.setReceipt(change);
  await assert.rejects(x.commit([{kind:'update',path:x.plan.intakePath,value:{mark:x.SERVER},merge:false}]));
  const d=x.ledger.diagnostic();assert.equal(d.unsafe,true);assert.equal(d.pending,1);assert.equal(d.applicationWrites,0);
  await assert.rejects(x.commit([{kind:'update',path:x.plan.intakePath,value:{mark:'retry'},merge:false}]));
  assert.equal(x.history.length,2);assert.throws(()=>x.ledger.close());
});

test('content change, preserved-field loss and unobserved extra fields cannot become baselines',async()=>{
  for(const mode of ['change','drop','extra']){
    const x=await fixture();x.setRead((data,p)=>p===x.plan.intakePath?mode==='change'?{...data,mark:'other'}:mode==='drop'?{mark:data.mark}:{...data,unplanned:true}:data);
    await assert.rejects(x.commit([{kind:'update',path:x.plan.intakePath,value:{mark:'intended'},merge:false}]));
    assert.equal(x.ledger.diagnostic().applicationWrites,0);assert.equal(x.ledger.diagnostic().unsafe,true);
  }
});

test('new dynamic grant/approval must be create-only; foreign paths, alias writes and getters are refused before dispatch',async()=>{
  const cases=[
    [{kind:'set',path:'publicIntakeUploadAuthorizations/grant-invalid',value:{a:1},merge:false}],
    [{kind:'set',path:'sensitiveDownloadApprovals/approval-invalid',value:{a:1},merge:false}],
    [{kind:'update',path:'users/synthetic-admin-2',value:{role:'admin'},merge:false}],
    [{kind:'update',path:'newHireIntakes/another-owner',value:{a:1},merge:false}],
  ];
  for(const changes of cases){const x=await fixture();await assert.rejects(x.commit(changes));assert.equal(x.history.length,1);}
  const x=await fixture(),row={kind:'update',path:x.plan.intakePath,value:{a:1},merge:false};
  assert.throws(()=>x.ledger.begin({kind:'JOURNEY',writes:[row,row]}));assert.equal(x.history.length,1);
  const y=await fixture();let invoked=0;const value={get forbidden(){invoked++;return 1;}};
  assert.throws(()=>y.ledger.begin({kind:'JOURNEY',writes:[{...row,path:y.plan.intakePath,value}]}));assert.equal(invoked,0);
});

test('single dynamic IDs, eight unique audits, three writes and 31-application-write caps cannot expand',async()=>{
  for(const collection of ['publicIntakeUploadAuthorizations','sensitiveDownloadApprovals']){
    const x=await fixture();await x.commit([{kind:'create',path:collection+'/first-id',value:{a:1},merge:false}]);
    await assert.rejects(x.commit([{kind:'create',path:collection+'/second-id',value:{a:1},merge:false}]));assert.equal(x.ledger.diagnostic().applicationWrites,1);
  }
  const x=await fixture();for(let n=0;n<8;n++)await x.commit([{kind:'create',path:'sensitiveVaultAuditEvents/'+String(n).padStart(8,'0')+'-0000-0000-0000-000000000000',value:{n},merge:false}]);
  await assert.rejects(x.commit([{kind:'create',path:'sensitiveVaultAuditEvents/99999999-0000-0000-0000-000000000000',value:{n:9},merge:false}]));
  assert.equal(x.ledger.diagnostic().auditPaths,8);
  const y=await fixture();for(let n=0;n<31;n++)await y.commit([{kind:'update',path:y.plan.intakePath,value:{n},merge:false}]);
  await assert.rejects(y.commit([{kind:'update',path:y.plan.intakePath,value:{n:32},merge:false}]));assert.equal(y.ledger.diagnostic().applicationWrites,31);
  const z=await fixture();assert.throws(()=>z.ledger.begin({kind:'JOURNEY',writes:Array.from({length:4},(_,n)=>({kind:'update',path:z.plan.intakePath,value:{n},merge:false}))}));
});

test('lost receipt, duplicate observe, readback drift and close while pending cannot yield validation credit',async()=>{
  const x=await fixture();x.ledger.begin({kind:'JOURNEY',writes:[{kind:'update',path:x.plan.intakePath,value:{mark:1},merge:false}]});
  await assert.rejects(x.ledger.validate());assert.throws(()=>x.ledger.close());assert.equal(x.ledger.diagnostic().pending,1);
  const y=await fixture();await assert.rejects(y.ledger.observe(Object.freeze({}),{}));assert.equal(y.ledger.diagnostic().unsafe,true);
  const z=await fixture();z.records.set(z.plan.intakePath,{...z.records.get(z.plan.intakePath),alien:true});await assert.rejects(z.ledger.validate());
});

test('issuer foundation plan cannot silently widen into journey and seed cannot be repeated',async()=>{
  assert.throws(()=>createLedger({plan:prepareDocumentFlowRuntimePlan(settings),db:{projectId:'pal-safety-hub-staging',doc(){}},
    isServerTimestamp:()=>false,isTimestamp:()=>false,readTimestamp:()=>{},isDelete:()=>false,earliestMillis:0}));
  const x=await fixture();await assert.rejects(x.commit([{kind:'create',path:x.plan.intakePath,value:{newSeed:true},merge:false}],'INTAKE_SEED'));
  assert.equal(x.ledger.diagnostic().seedWrites,1);assert.equal(x.history.length,1);
});

test('literal Timestamp lookalikes and sentinels in committed readback are refused',async()=>{
  const x=await fixture();
  await x.commit([{kind:'update',path:x.plan.intakePath,value:{literal:x.Stamp.fromMillis(Date.now()),empty:{}},merge:false}]);
  const row=x.records.get(x.plan.intakePath),literal=row.literal;
  x.records.set(x.plan.intakePath,{...row,literal:{$p6Time:{seconds:literal.seconds,nanoseconds:literal.nanoseconds}}});
  await assert.rejects(x.ledger.validate());
  const y=await fixture();await y.commit([{kind:'update',path:y.plan.intakePath,value:{empty:{}},merge:false}]);
  y.records.set(y.plan.intakePath,{...y.records.get(y.plan.intakePath),empty:y.SERVER});
  await assert.rejects(y.ledger.validate());
});

test('changed content with unchanged witnessed version is refused',async()=>{
  const x=await fixture(),p=x.plan.intakePath,prior=x.versions.get(p);
  x.setReceipt(receipt=>{x.versions.set(p,prior);return {...receipt,writes:receipt.writes.map(w=>({...w,updateTime:prior}))};});
  await assert.rejects(x.commit([{kind:'update',path:p,value:{newContent:true},merge:false}]));
  assert.equal(x.ledger.diagnostic().applicationWrites,0);
  assert.equal(x.ledger.diagnostic().firstBindFailure.check,'WRITE_VERSION');
});

test('duplicate and inconsistent server-time transforms cannot bind',async()=>{
  for(const mode of ['duplicate','different']){
    const x=await fixture();x.setReceipt(receipt=>{
      const first=receipt.writes[0].transforms[0];
      const extra=mode==='duplicate'?first:{...first,field:'second',value:x.Stamp.fromMillis(Date.now()+1)};
      return {...receipt,writes:[{...receipt.writes[0],transforms:[first,extra]}]};
    });
    await assert.rejects(x.commit([{kind:'update',path:x.plan.intakePath,value:{mark:x.SERVER},merge:false}]));
    assert.equal(x.ledger.diagnostic().applicationWrites,0);
  }
});

test('proxy, sparse array and receipt getters never invoke attacker code',async()=>{
  let traps=0;const proxy=new Proxy({},{ownKeys(){traps++;return [];},getPrototypeOf(){traps++;return Object.prototype;}});
  const x=await fixture();assert.throws(()=>x.ledger.begin(proxy));assert.equal(traps,0);
  const y=await fixture();assert.throws(()=>y.ledger.begin({kind:'JOURNEY',writes:new Array(1)}));
  const z=await fixture(),token=z.ledger.begin({kind:'JOURNEY',writes:[{kind:'update',path:z.plan.intakePath,value:{a:1},merge:false}]});
  let getters=0;await assert.rejects(z.ledger.observe(token,{get commitTime(){getters++;return null;},writes:[]}));assert.equal(getters,0);
});

test('close or reentry during asynchronous readback retains pending uncertainty',async()=>{
  for(const action of ['close','begin']){
    const x=await fixture();let attacked=false;
    x.setRead((value,p)=>{if(!attacked){attacked=true;assert.throws(()=>action==='close'?x.ledger.close():x.ledger.begin({kind:'JOURNEY',writes:[]}));}return value;});
    await assert.rejects(x.commit([{kind:'update',path:x.plan.intakePath,value:{a:1},merge:false}]));
    assert.equal(x.ledger.diagnostic().applicationWrites,0);assert.equal(x.ledger.diagnostic().pending,1);assert.equal(x.ledger.diagnostic().unsafe,true);
  }
});

test('stale same-content receipt cannot settle a later operation',async()=>{
  const x=await fixture(),p=x.plan.intakePath;
  await x.commit([{kind:'update',path:p,value:{same:'value'},merge:false}]);
  const prior=x.history.at(-1).receipt;
  const token=x.ledger.begin({kind:'JOURNEY',writes:[{kind:'update',path:p,value:{same:'value'},merge:false}]});
  // Existing content and updateTime both match this old receipt. That alone
  // is insufficient to claim a new operation happened.
  await assert.rejects(x.ledger.observe(token,prior));
  assert.equal(x.ledger.diagnostic().applicationWrites,1);assert.equal(x.ledger.diagnostic().pending,1);
});

test('foreign token cannot settle matching current write and receipt',async()=>{
  const x=await fixture(),p=x.plan.intakePath,foreign=Object.freeze({});
  x.ledger.begin({kind:'JOURNEY',writes:[{kind:'update',path:p,value:{mark:true},merge:false}]});
  const time=x.Stamp.fromMillis(Date.now()+1);x.records.set(p,{...x.records.get(p),mark:true});x.versions.set(p,time);
  await assert.rejects(x.ledger.observe(foreign,{commitTime:time,writes:[{path:p,updateTime:time,transforms:[]}]}));
  assert.equal(x.ledger.diagnostic().applicationWrites,0);assert.equal(x.ledger.diagnostic().pending,1);
});

test('classifier reentry cannot return a dispatch token after terminal close or nested begin',()=>{
  for(const port of ['isTimestamp','readTimestamp','isServerTimestamp','isDelete'])for(const action of ['close','begin']){
    const plan=prepareDocumentFlowJourneyPlan(settings),stamp=Object.freeze({literal:true});
    let ledger,attacked=false;
    const attack=()=>{if(attacked)return;attacked=true;assert.throws(()=>action==='close'?ledger.close():ledger.begin({kind:'JOURNEY',writes:[]}));};
    const options={plan,db:{projectId:plan.project,doc(){assert.fail('no dispatch/readback allowed');}},
      isTimestamp:value=>{if(port==='isTimestamp')attack();return port==='readTimestamp'&&value===stamp;},
      readTimestamp:()=>{attack();return {seconds:1,nanoseconds:0};},
      isServerTimestamp:()=>{if(port==='isServerTimestamp')attack();return false;},
      isDelete:()=>{if(port==='isDelete')attack();return false;},earliestMillis:0};
    ledger=createLedger(options);
    assert.throws(()=>ledger.begin({kind:'INTAKE_SEED',writes:[{kind:'create',path:plan.intakePath,value:{mark:stamp},merge:false}]}));
    assert.equal(attacked,true);
    const result=ledger.diagnostic();
    assert.equal(result.unsafe,true);assert.equal(result.pending,0);assert.equal(result.seeded,false);assert.equal(result.seedWrites,0);
  }
});

test('admission classifier reentry cannot admit paths after the intent snapshot',()=>{
  for(const action of ['close','begin']){
    const plan=prepareDocumentFlowJourneyPlan(settings);
    let ledger,attacked=false;
    const classify=value=>{
      // Caller values are mutable; only the captured intended value is frozen.
      if(!attacked&&Object.isFrozen(value)){
        attacked=true;assert.throws(()=>action==='close'?ledger.close():ledger.begin({kind:'JOURNEY',writes:[]}));
      }
      return false;
    };
    ledger=createLedger({plan,db:{projectId:plan.project,doc(){assert.fail('no dispatch/readback allowed');}},
      isTimestamp:()=>false,readTimestamp:()=>assert.fail('no literal time'),
      isServerTimestamp:()=>false,isDelete:classify,earliestMillis:0});
    assert.throws(()=>ledger.begin({kind:'INTAKE_SEED',writes:[{kind:'create',path:plan.intakePath,value:{mark:{}},merge:false}]}));
    assert.equal(attacked,true);
    const result=ledger.diagnostic();assert.equal(result.unsafe,true);assert.equal(result.pending,0);assert.equal(result.trackedPaths,0);
  }
});
