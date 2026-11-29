// Separately approved runtime only. Every SDK/application load is after guard.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {catalogFixtureLinkProvenance,catalogFixtureTimestamp,classifyCatalogPrimaryFailure} from './history-catalog-fixture-contract.mjs';
const projectId='demo-pal-package8-field-read-transactions';
if(process.env.FIRESTORE_EMULATOR_HOST!=='127.0.0.1:8095'||process.env.GCLOUD_PROJECT!==projectId||
  process.env.GOOGLE_CLOUD_PROJECT!==projectId||process.env.PAL_APPROVED_HISTORY_CATALOG!=='CONTROL_ROOM_ONE_RUN')throw Error('P8_CATALOG_DEMO_GUARD_DENIED');
const sha=b=>createHash('sha256').update(b).digest('hex'),hash=v=>sha(JSON.stringify(v));
const mark=s=>console.log('P8_HISTORY_CATALOG_'+s);
const manifestUrl=new URL('../../PAL_CONTROL/PACKAGE_8_10_HISTORY_CATALOG_SOURCE_MANIFEST.json',import.meta.url);
assert.equal(sha(fs.readFileSync(manifestUrl)),'7b9bafd1a660100ec2454e0e45d4dc6e5f9464eab5fa4d74443b4bc23a5a1d1b');
for(const row of JSON.parse(fs.readFileSync(manifestUrl,'utf8')).files)if(row.source!=='generated-candidate-entry'){
  assert.match(row.source,/^(?:functions|functions-employee-link)\/[^/\\:]+$/);
  assert.equal(sha(fs.readFileSync(new URL('../../'+row.source,import.meta.url))),row.sourceSha256);
}
assert.equal(sha(fs.readFileSync(new URL('../linked-field-history-fixture.mjs',import.meta.url))),'240453edc781bd667209f0a2aec5cc9af665e6f63298321daedc558b91a49515');
mark('GUARD_PASS');

test('bounded history catalog enforces actual SDK queries sessions grants and receipt privacy',{timeout:75000},async()=>{
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-script-policy-3139c79-r03/candidate',sdk=createRequire(root+'/package.json');
  function pin(spec,expected){const file=sdk.resolve(spec),real=fs.realpathSync(file),relative=path.relative(fs.realpathSync(root),real);
    assert.ok(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative));assert.equal(sha(fs.readFileSync(real)),expected);}
  pin('firebase-admin/app','8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b');
  pin('firebase-admin/firestore','6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98');
  pin('firebase-functions/v2/https','d04105582d3f850c4e4729c94963a4f832fd2f4826e689de0bf67e11a3c0a964');
  const {initializeApp,deleteApp}=sdk('firebase-admin/app'),{getFirestore,Timestamp,FieldValue}=sdk('firebase-admin/firestore');
  const {onCall,HttpsError}=sdk('firebase-functions/v2/https'),require=createRequire(import.meta.url);
  const {createLinkedFieldCallableCandidate,createLinkedFieldHistoryCatalogCallableCandidate}=require('../../functions/linked-field-callable-candidate');
  const {createIncidentReviewerAccess}=require('../../functions/incident-reviewer-access');
  const {snapshotLinkedFieldAuth:ah,snapshotLinkedFieldEmployee:eh}=require('../../functions/linked-field-snapshot-providers');
  const {projectUnlockedLinkedIdentity}=require('../../functions/linked-identity-pair-projection');
  const {historyFixture}=await import('../linked-field-history-fixture.mjs');
  const author='p8-catalog-author',peer='p8-catalog-peer',admin='p8-catalog-admin',project='p8-catalog-project';
  const auths=new Map(),expected=new Map(),now=1000,sub=n=>'s_'+n.toString(16).padStart(64,'0');
  for(const uid of [author,peer,admin]){
    const employeeId=uid+'-employee',email=uid+'@example.invalid';
    const auth={uid,email,emailVerified:true,disabled:false,tokensValidAfterTime:new Date(900000).toISOString(),
      multiFactor:{enrolledFactors:[{uid:'p8-catalog-factor',factorId:'phone'}]}};auths.set(uid,auth);
    const employee={id:employeeId,emailCanonical:email,identityVersion:1};
    const link={authUid:uid,authEmailCanonical:email,employeeId,intakeId:'',state:'active',version:3,authSnapshotHash:ah(auth),employeeSnapshotHash:eh(employee),
      ...catalogFixtureLinkProvenance,lockVersion:3};
    const claim=Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]]));
    assert.equal(projectUnlockedLinkedIdentity({actorUid:uid,linkDocumentId:uid,claimDocumentId:employeeId,link,claim}).allowed,true);
    expected.set('users/'+uid,{uid,email,accountState:'active',disabled:false,...(uid===admin?{role:'admin',accessLevel:'admin'}:{})});
    expected.set('employees/'+employeeId,employee);expected.set('employeeIdentityLinks/'+uid,link);
    expected.set('employeeIdentityClaims/'+employeeId,claim);
  }
  expected.set('projects/'+project,{status:'active',memberUids:[author,peer,admin],foremanUids:[]});
  function add(n,form='harness-checklist',owner=author,state=null){
    const r=historyFixture(form,'auth-1',state).record,id=sub(n);r.operationId=id.slice(2);
    r.binding={...r.binding,projectId:project,authUid:owner,employeeId:owner+'-employee'};
    r.createdAt=catalogFixtureTimestamp(Timestamp,100,123456000);if(r.attestation)r.attestation.actorUid=owner;
    const common=Object.fromEntries(['schemaVersion','operationId','requestFingerprint','correlationId','createdAt'].map(k=>[k,r[k]]));
    expected.set('projects/'+project+'/fieldForms/'+id,r);
    expected.set('employeeFieldSubmissionOperations/'+r.operationId,{...common,binding:r.binding,completion:r.completion,
      result:{status:r.completion.state,submissionId:id,correlationId:r.correlationId}});
    expected.set('employeeFieldSubmissionAudits/'+r.operationId,{...common,event:'field-submission-created',result:r.completion.state,
      completionPolicyVersion:r.completion.policyVersion,actorHash:hash([r.schemaVersion,'actor',owner]),employeeHash:hash([r.schemaVersion,'employee',r.binding.employeeId]),
      projectHash:hash([r.schemaVersion,'project',project]),bindingHash:hash(r.binding),submissionId:id});
  }
  for(let i=1;i<=20;i++)add(i);add(21,'incident-report');add(22,'ppe-inspection-checklist',author,'draft');
  add(23,'harness-checklist',peer);add(24,'incident-report',peer);add(25,'harness-checklist',peer,'draft');
  const grantId=hash(['incident-reviewer-access-v1','grant',project,sub(21),peer]);
  const keys=['p8-catalog-grant-key','p8-catalog-revoke-key'];
  const receiptPaths=keys.flatMap(key=>{const id=hash(['incident-reviewer-access-v1','operation',admin,key]);
    return ['incidentReviewerOperations/'+id,'incidentReviewerAudits/'+id];});
  const manifest=Object.freeze([...expected.keys(),'incidentReviewerGrants/'+grantId,...receiptPaths]);
  assert.equal(manifest.length,93);assert.equal(new Set(manifest).size,93);
  const app=initializeApp({projectId},'pal-p8-history-catalog-demo'),db=getFirestore(app);
  const authApi={getUser:async uid=>{assert.ok(auths.has(uid));return structuredClone(auths.get(uid));}};
  const auth=uid=>({uid,token:{email:uid+'@example.invalid',email_verified:true,auth_time:990,iat:995,exp:1200,
    firebase:{sign_in_second_factor:'phone',second_factor_identifier:'p8-catalog-factor'}}});
  const options={onCall,HttpsError,db,authApi,Timestamp,FieldValue,now:()=>now,readActivationMode:()=> 'enabled',
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
  const routes=createLinkedFieldHistoryCatalogCallableCandidate(options);
  const list=(scope='mine',uid=author,after=null)=>routes.listLinkedEmployeeFieldHistoryV1.run({auth:auth(uid),data:{projectId:project,scope,after}});
  const denied=p=>assert.rejects(p,e=>e instanceof HttpsError&&e.code==='permission-denied');
  let began=false;
  try{
    assert.ok((await db.getAll(...manifest.map(p=>db.doc(p)))).every(r=>!r.exists));began=true;
    const seed=db.batch();for(const [p,value] of expected)seed.create(db.doc(p),value);await seed.commit();mark('SEEDED');
    let backendCalls=0,bodyReads=0;const blocked=new Proxy({}, {get(){backendCalls++;throw Error('BACKEND_MUST_NOT_RUN');}});
    const disabled={...options,db:blocked,authApi:blocked,readActivationMode:()=> 'disabled'};
    const handles={...createLinkedFieldCallableCandidate(disabled),...createLinkedFieldHistoryCatalogCallableCandidate(disabled)};
    assert.deepEqual(Object.keys(handles).sort(),['changeIncidentReviewerV1','getLinkedEmployeeFieldRecordV1','listLinkedEmployeeFieldHistoryV1']);
    for(const handle of Object.values(handles)){
      const e=handle.__endpoint;assert.equal(e.platform,'gcfv2');assert.deepEqual(e.region,['us-central1']);
      assert.equal(e.availableMemoryMb,256);assert.equal(e.timeoutSeconds,30);assert.equal(e.minInstances,0);assert.equal(e.maxInstances,1);
      assert.equal(e.concurrency,1);assert.equal(e.cpu,1);assert.equal(e.serviceAccountEmail,options.serviceAccount);
      const request={auth:auth(author)};Object.defineProperty(request,'data',{get(){bodyReads++;throw Error('BODY_MUST_NOT_RUN');},enumerable:true});
      await assert.rejects(handle.run({}),e=>e instanceof HttpsError&&e.code==='unauthenticated'&&e.message==='Authentication required.');
      await assert.rejects(handle.run(request),e=>e instanceof HttpsError&&e.code==='failed-precondition'&&e.message==='Employee-link state is not eligible.');
    }
    assert.equal(backendCalls,0);assert.equal(bodyReads,0);mark('SDK_GUARDS_PASS');
    const mine=await list();assert.equal(mine.items.length,20);mark('MINE_PASS');
    const completed=await list('project-completed');assert.equal(completed.items.length,20);mark('COMPLETED_PASS');
    assert.equal((await list('incident-review',peer)).items.length,0);assert.equal((await list('mine',admin)).items.length,0);
    assert.doesNotMatch(JSON.stringify([mine,completed]),/payload|documentData|description|example.invalid|reviewerUid|employeeId/);mark('STREAMS_PASS');
    assert.equal(mine.nextAfter,sub(20));assert.deepEqual((await list('mine',author,mine.nextAfter)).items.map(x=>x.id),[sub(21),sub(22)]);
    assert.deepEqual((await list('project-completed',author,completed.nextAfter)).items.map(x=>x.id),[sub(23)]);mark('PAGINATION_PASS');
    // Capture canonical planned writes, NOT observed documents, as cleanup
    // expectations. Only five predeclared grant/receipt paths are writable.
    const capture={...db,doc:p=>db.doc(p),collection:p=>db.collection(p),runTransaction:(callback,settings)=>db.runTransaction(tx=>callback({
      get:ref=>tx.get(ref),create:(ref,value)=>{assert.ok(ref.path==='incidentReviewerGrants/'+grantId||receiptPaths.includes(ref.path));
        if(expected.has(ref.path))assert.deepEqual(expected.get(ref.path),value);expected.set(ref.path,value);tx.create(ref,value);},
      set:(ref,value)=>{assert.equal(ref.path,'incidentReviewerGrants/'+grantId);expected.set(ref.path,value);tx.set(ref,value);}}),settings)};
    const reviewer=createIncidentReviewerAccess({db:capture,authApi,now:()=>now,serverTimestamp:()=>catalogFixtureTimestamp(Timestamp,now,123000),
      readTimestamp:t=>({seconds:t.seconds,nanoseconds:t.nanoseconds})});
    const body={action:'grant',projectId:project,submissionId:sub(21),reviewerUid:peer,expectedVersion:0,correlationId:'p8-catalog-correlation',idempotencyKey:keys[0]};
    await reviewer.execute(body,{auth:auth(admin)});assert.deepEqual((await list('incident-review',peer)).items.map(x=>x.id),[sub(21)]);
    assert.equal((await list('incident-review',admin)).items.length,0);
    await reviewer.execute({...body,action:'revoke',expectedVersion:1,idempotencyKey:keys[1]},{auth:auth(admin)});
    assert.equal((await list('incident-review',peer)).items.length,0);await reviewer.execute(body,{auth:auth(admin)});
    assert.equal((await list('incident-review',peer)).items.length,0);mark('REVIEW_PASS');
    auths.get(author).tokensValidAfterTime=new Date(999000).toISOString();await denied(list());
    auths.get(author).tokensValidAfterTime=new Date(900000).toISOString();mark('REVOKED_SESSION_PASS');
    const audit='employeeFieldSubmissionAudits/'+sub(21).slice(2),corrupt={...expected.get(audit),actorHash:'0'.repeat(64)};
    await db.doc(audit).set(corrupt);expected.set(audit,corrupt);await denied(list('mine',author,sub(20)));mark('NEGATIVE_RECEIPT_PASS');
    mark('MATRIX_PASS');
  }catch(error){
    // A cleanup assertion must not erase the primary operation failure. Only
    // this fixed label is exposed; the original error remains private TAP data.
    console.log('P8_CATALOG_PRIMARY_FAILURE='+classifyCatalogPrimaryFailure(error));throw error;
  }finally{
    try{
      if(began){
        const rows=await db.getAll(...manifest.map(p=>db.doc(p)));
        // Validate the COMPLETE known manifest before the first removal. No
        // collection scan, recursive delete, repair or ownership-by-path alone.
        for(let i=0;i<manifest.length;i++)if(rows[i].exists){assert.ok(expected.has(manifest[i]));assert.deepEqual(rows[i].data(),expected.get(manifest[i]));}
        for(let i=0;i<manifest.length;i++)if(rows[i].exists)await db.doc(manifest[i]).delete();
        assert.ok((await db.getAll(...manifest.map(p=>db.doc(p)))).every(r=>!r.exists));mark('FIXTURE_CLEANUP_PASS');
      }
    }finally{try{await db.terminate();}finally{await deleteApp(app);}}
  }
  mark('CLOSED_PASS');
});
