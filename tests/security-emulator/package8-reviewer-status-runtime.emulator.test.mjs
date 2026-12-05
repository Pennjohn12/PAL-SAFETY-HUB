// Separately approved Firestore-only demo. No SDK resolution before exact guard.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {validateReviewerStatusRows} from './reviewer-status-runtime-fixture.mjs';
import {classifyCatalogPrimaryFailure} from './history-catalog-fixture-contract.mjs';
const projectId='demo-pal-package8-field-read-transactions';
if(process.env.FIRESTORE_EMULATOR_HOST!=='127.0.0.1:8095'||process.env.GCLOUD_PROJECT!==projectId||
  process.env.GOOGLE_CLOUD_PROJECT!==projectId||process.env.PAL_APPROVED_REVIEWER_STATUS_RUNTIME!=='CONTROL_ROOM_ONE_RUN')throw Error('P8_REVIEWER_STATUS_RUNTIME_GUARD_DENIED');
const sha=b=>createHash('sha256').update(b).digest('hex'),hash=v=>sha(JSON.stringify(v));
const mark=s=>console.log('P8_REVIEWER_STATUS_RUNTIME_'+s);
const manifestUrl=new URL('../../PAL_CONTROL/PACKAGE_8_10_REVIEWER_STATUS_SOURCE_MANIFEST.json',import.meta.url);
assert.equal(sha(fs.readFileSync(manifestUrl)),'b199d27fb414788dd217c415e6ecd22c28a47880f4a26091410129aeb5f9c754');
for(const row of JSON.parse(fs.readFileSync(manifestUrl,'utf8')).files)if(row.source!=='generated-candidate-entry'){
  assert.match(row.source,/^(?:functions|functions-employee-link)\/[^/\\:]+$/);
  assert.equal(sha(fs.readFileSync(new URL('../../'+row.source,import.meta.url))),row.sourceSha256);
}
mark('GUARD_PASS');
test('connected reviewer status audits CAS grants revocation and submission history',{timeout:75000},async()=>{
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-script-policy-3139c79-r03/candidate',sdk=createRequire(root+'/package.json');
  function pin(spec,expected){const real=fs.realpathSync(sdk.resolve(spec)),relative=path.relative(fs.realpathSync(root),real);
    assert.ok(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative));assert.equal(sha(fs.readFileSync(real)),expected);}
  pin('firebase-admin/app','8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b');
  pin('firebase-admin/firestore','6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98');
  pin('firebase-functions/v2/https','d04105582d3f850c4e4729c94963a4f832fd2f4826e689de0bf67e11a3c0a964');
  const {initializeApp,deleteApp}=sdk('firebase-admin/app'),{getFirestore,Timestamp,FieldValue}=sdk('firebase-admin/firestore');
  const {onCall,HttpsError}=sdk('firebase-functions/v2/https'),require=createRequire(import.meta.url);
  const {createLinkedFieldSubmissionCallableCandidate,createLinkedFieldCallableCandidate,createLinkedFieldHistoryCatalogCallableCandidate}=require('../../functions/linked-field-callable-candidate');
  const {createIncidentReviewerStatusCallableCandidate}=require('../../functions/incident-reviewer-status-callable-candidate');
  const {createLinkedFieldTimestampProviders}=require('../../functions/linked-field-submission-production-binding');
  const {snapshotLinkedFieldAuth:ah,snapshotLinkedFieldEmployee:eh}=require('../../functions/linked-field-snapshot-providers');
  const catalog=require('../../functions/linked-field-form-catalog.json');
  const author='p8-connected-author',peer='p8-connected-peer',project='p8-connected-project',auths=new Map(),seed=new Map(),planned=new Map();
  for(const uid of [author,peer]){
    const email=uid+'@example.invalid',employeeId=uid+'-employee';
    const auth={uid,email,emailVerified:true,disabled:false,tokensValidAfterTime:new Date(900000).toISOString()};auths.set(uid,auth);
    const employee={id:employeeId,emailCanonical:email,identityVersion:1};
    const link={authUid:uid,authEmailCanonical:email,employeeId,intakeId:'',state:'active',version:3,lockVersion:3,
      creatorUid:'p8-connected-office',approvingUid:'p8-connected-admin',authSnapshotHash:ah(auth),employeeSnapshotHash:eh(employee)};
    seed.set('users/'+uid,{uid,email,accountState:'active',disabled:false});seed.set('employees/'+employeeId,employee);
    seed.set('employeeIdentityLinks/'+uid,link);seed.set('employeeIdentityClaims/'+employeeId,
      Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]])));
  }
  seed.set('projects/'+project,{status:'active',memberUids:[author,peer],foremanUids:[]});
  const keys=['p8-connected-final','p8-connected-incident'];
  const groups=keys.map(key=>{const id=hash(['linked-field-submission-v1','operation',author,key]);
    return ['projects/'+project+'/fieldForms/s_'+id,'employeeFieldSubmissionOperations/'+id,'employeeFieldSubmissionAudits/'+id];});
  const submissionSeed=new Map(seed),admin='p8-connected-status-admin';
  seed.set('users/'+admin,{uid:admin,email:admin+'@example.invalid',role:'admin',accessLevel:'admin',accountState:'active',disabled:false});
  auths.set(admin,{uid:admin,email:admin+'@example.invalid',emailVerified:true,disabled:false,tokensValidAfterTime:new Date(900000).toISOString(),
    multiFactor:{enrolledFactors:[{uid:'synthetic-factor',factorId:'phone'}]}});
  const incidentId=groups[1][0].split('/').at(-1),version='incident-reviewer-access-v1';
  const grantId=hash([version,'grant',project,incidentId,peer]),grantOp=hash([version,'operation',admin,'connected-reviewer-grant']),revokeOp=hash([version,'operation',admin,'connected-reviewer-revoke']);
  const reviewerPaths=['incidentReviewerGrants/'+grantId,'incidentReviewerOperations/'+grantOp,'incidentReviewerAudits/'+grantOp,
    'incidentReviewerOperations/'+revokeOp,'incidentReviewerAudits/'+revokeOp],lookupPaths=[];
  const fixedManifest=[...seed.keys(),...groups.flat(),...reviewerPaths];assert.equal(fixedManifest.length,21);assert.equal(new Set(fixedManifest).size,21);
  const manifestNow=()=>[...fixedManifest,...lookupPaths];let expectedLookup=null;
  const app=initializeApp({projectId},'pal-p8-connected-submission-demo'),db=getFirestore(app);
  const authApi={getUser:async uid=>{assert.ok(auths.has(uid));return structuredClone(auths.get(uid));}};
  const auth=uid=>({uid,token:{email:uid+'@example.invalid',email_verified:true,auth_time:990,iat:995,exp:1200}});
  // Capture deterministic PLANNED creates before commit, never adopt rows read
  // from Firestore as ownership. Real SDK Timestamp/FieldValue binding retained.
  function captureWrite(tx,kind,ref,value){
    if(ref.path.startsWith('incidentReviewerAudits/lookup_')){
      assert.equal(kind,'create');assert.ok(expectedLookup);
      assert.match(ref.path,/^incidentReviewerAudits\/lookup_[a-f0-9]{64}$/);
      const schema='incident-reviewer-status-v1',auditId=ref.path.split('/').at(-1);
      const {createdAt,...fields}=value;
      assert.deepEqual(fields,{schemaVersion:schema,event:'incident-reviewer-assignment-status-viewed',auditId,
        adminHash:hash([schema,'admin',admin]),reviewerHash:hash([schema,'reviewer',peer]),projectHash:hash([schema,'project',project]),
        incidentHash:hash([schema,'incident',incidentId]),correlationHash:hash([schema,'correlation','connected-status']),
        state:expectedLookup.state,version:expectedLookup.version});
      if(!lookupPaths.includes(ref.path)){assert.ok(lookupPaths.length<3);lookupPaths.push(ref.path);}
    }else assert.ok([...groups.flat(),...reviewerPaths].includes(ref.path));
    const key=ref.path===reviewerPaths[0]?'updatedAt':'createdAt',fields={...value};delete fields[key];
    if(planned.has(ref.path)&&ref.path!==reviewerPaths[0])assert.deepEqual(planned.get(ref.path),fields);
    planned.set(ref.path,fields);tx[kind](ref,value);
  }
  const capture={doc:p=>db.doc(p),collection:p=>db.collection(p),runTransaction:(callback,settings)=>db.runTransaction(tx=>callback({
    get:ref=>tx.get(ref),create:(ref,value)=>captureWrite(tx,'create',ref,value),set:(ref,value)=>captureWrite(tx,'set',ref,value)}),settings)};
  const options={onCall,HttpsError,db:capture,authApi,Timestamp,FieldValue,now:()=>1000,readActivationMode:()=> 'enabled',
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
  const submit=createLinkedFieldSubmissionCallableCandidate(options).submitLinkedEmployeeFieldFormV2;
  const read=createLinkedFieldCallableCandidate({...options,db}).getLinkedEmployeeFieldRecordV1;
  const change=createLinkedFieldCallableCandidate(options).changeIncidentReviewerV1;
  const status=createIncidentReviewerStatusCallableCandidate(options).getIncidentReviewerAssignmentStatusV1;
  const adminAuth=()=>({...auth(admin),token:{...auth(admin).token,firebase:{sign_in_second_factor:'phone',second_factor_identifier:'synthetic-factor'}}});
  const statusBody={projectId:project,submissionId:incidentId,reviewerUid:peer,correlationId:'connected-status'};
  const changeBody={action:'grant',projectId:project,submissionId:incidentId,reviewerUid:peer,expectedVersion:0,
    correlationId:'connected-reviewer',idempotencyKey:'connected-reviewer-grant'};
  const lookup=async(state,version)=>{
    expectedLookup={state,version};const result=await status.run({auth:adminAuth(),data:statusBody});expectedLookup=null;
    assert.deepEqual(result,{state,version,correlationId:'connected-status'});
    // The audit is visible AFTER the callable resolves, not merely planned.
    const row=await db.doc(lookupPaths.at(-1)).get();assert.equal(row.exists,true);assert.equal(row.data().state,state);assert.equal(row.data().version,version);
    return result;
  };
  const list=createLinkedFieldHistoryCatalogCallableCandidate({...options,db}).listLinkedEmployeeFieldHistoryV1;
  const finalPayload={date:'2026-10-26',inspector_name:'Synthetic inspector'};
  for(const [key,rule] of Object.entries(catalog.forms['harness-checklist']))if(rule.kind==='radio')finalPayload[key]=rule.values[0];
  const requests=[{projectId:project,formType:'harness-checklist',boundedFormPayload:finalPayload,correlationId:'connected-final',idempotencyKey:keys[0]},
    {projectId:project,formType:'incident-report',boundedFormPayload:{incident_description:'Synthetic initial incident'},correlationId:'connected-incident',idempotencyKey:keys[1]}];
  const denies=p=>assert.rejects(p,e=>e instanceof HttpsError&&e.code==='permission-denied');
  const absent=async()=>assert.ok((await db.getAll(...groups.flat().map(p=>db.doc(p)))).every(r=>!r.exists));
  let began=false;const earliestSeconds=Math.floor(Date.now()/1000)-2;
  try{
    assert.ok((await db.getAll(...manifestNow().map(p=>db.doc(p)))).every(r=>!r.exists));began=true;
    const batch=db.batch();for(const [p,row] of seed)batch.create(db.doc(p),row);await batch.commit();mark('SEEDED');
    let bodyReads=0,backendReads=0;const blocked=new Proxy({},{get(){backendReads++;throw Error('BACKEND_MUST_NOT_RUN');}});
    const disabled=createLinkedFieldSubmissionCallableCandidate({...options,db:blocked,authApi:blocked,readActivationMode:()=> 'disabled'}).submitLinkedEmployeeFieldFormV2;
    const bodyTrap={auth:auth(author)};Object.defineProperty(bodyTrap,'data',{enumerable:true,get(){bodyReads++;throw Error('BODY_MUST_NOT_RUN');}});
    await assert.rejects(disabled.run({}),e=>e instanceof HttpsError&&e.code==='unauthenticated');
    await assert.rejects(disabled.run(bodyTrap),e=>e instanceof HttpsError&&e.code==='failed-precondition');
    assert.equal(bodyReads,0);assert.equal(backendReads,0);mark('EARLY_GUARDS_PASS');
    await denies(submit.run({auth:auth(author),data:{...requests[0],boundedFormPayload:{}}}));
    for(const field of ['intent','actorUid','completion'])await denies(submit.run({auth:auth(author),data:{...requests[0],[field]:'forged'}}));
    await absent();mark('INVALID_DENIALS_PASS');
    for(let i=0;i<2;i++){
      const result=await submit.run({auth:auth(author),data:requests[i]});
      assert.equal(result.submissionId,groups[i][0].split('/').at(-1));assert.equal(result.status,i?'needs-review':'completed');
      const before=await db.getAll(...groups[i].map(p=>db.doc(p)));assert.ok(before.every(r=>r.exists));
      assert.deepEqual(await submit.run({auth:auth(author),data:requests[i]}),result);
      const after=await db.getAll(...groups[i].map(p=>db.doc(p)));assert.deepEqual(after.map(r=>r.data()),before.map(r=>r.data()));
      const request={projectId:project,submissionId:result.submissionId};
      const record=await read.run({auth:auth(author),data:request});assert.equal(record.status,result.status);assert.deepEqual(record.documentData,requests[i].boundedFormPayload);
      if(i)await denies(read.run({auth:auth(peer),data:request}));
      mark(i?'INCIDENT_PASS':'FINAL_PASS');
    }
    const mine=await list.run({auth:auth(author),data:{projectId:project,scope:'mine',after:null}});
    assert.deepEqual(mine.items.map(r=>r.id),groups.map(g=>g[0].split('/').at(-1)).sort());
    const completed=await list.run({auth:auth(peer),data:{projectId:project,scope:'project-completed',after:null}});
    assert.deepEqual(completed.items.map(r=>r.id),[groups[0][0].split('/').at(-1)]);mark('CATALOG_PASS');
    const beforeStatus=lookupPaths.length;
    await denies(status.run({auth:auth(author),data:statusBody}));
    // Isolate MFA age from token revocation: an otherwise valid old token
    // must fail the five-minute MFA gate, not a later tokensValidAfter cutoff.
    const validAfter=auths.get(admin).tokensValidAfterTime;
    auths.get(admin).tokensValidAfterTime=new Date(0).toISOString();
    try{await denies(status.run({auth:{...adminAuth(),token:{...adminAuth().token,auth_time:600}},data:statusBody}));}
    finally{auths.get(admin).tokensValidAfterTime=validAfter;}
    assert.equal(lookupPaths.length,beforeStatus);mark('STATUS_DENIALS_PASS');
    const absentStatus=await lookup('absent',0);assert.equal((await db.doc(reviewerPaths[0]).get()).exists,false);mark('STATUS_ABSENT_PASS');
    const grantRequest={...changeBody,expectedVersion:absentStatus.version};
    assert.deepEqual(await change.run({auth:adminAuth(),data:grantRequest}),{status:'recorded',action:'grant',version:1,correlationId:'connected-reviewer'});
    const grantBefore=await db.doc(reviewerPaths[0]).get();
    const activeStatus=await lookup('active',1);assert.deepEqual((await db.doc(reviewerPaths[0]).get()).data(),grantBefore.data());
    await denies(change.run({auth:adminAuth(),data:{...changeBody,idempotencyKey:'connected-stale-version'}}));
    await denies(change.run({auth:adminAuth(),data:{...changeBody,reviewerUid:admin,idempotencyKey:'connected-self-grant'}}));
    const peerIncident=await read.run({auth:auth(peer),data:{projectId:project,submissionId:incidentId}});assert.equal(peerIncident.status,'needs-review');mark('STATUS_ACTIVE_CAS_PASS');
    assert.deepEqual(await change.run({auth:adminAuth(),data:{...changeBody,action:'revoke',expectedVersion:activeStatus.version,idempotencyKey:'connected-reviewer-revoke'}}),
      {status:'recorded',action:'revoke',version:2,correlationId:'connected-reviewer'});
    await lookup('revoked',2);await denies(read.run({auth:auth(peer),data:{projectId:project,submissionId:incidentId}}));
    assert.equal(lookupPaths.length,3);mark('STATUS_REVOKED_PASS');
    auths.get(admin).tokensValidAfterTime=new Date(999000).toISOString();
    await denies(status.run({auth:adminAuth(),data:statusBody}));assert.equal(lookupPaths.length,3);mark('STATUS_SESSION_DENIAL_PASS');
    auths.get(author).tokensValidAfterTime=new Date(999000).toISOString();
    await denies(submit.run({auth:auth(author),data:requests[0]}));
    await denies(read.run({auth:auth(author),data:{projectId:project,submissionId:groups[0][0].split('/').at(-1)}}));
    await denies(list.run({auth:auth(author),data:{projectId:project,scope:'mine',after:null}}));mark('REVOKED_SESSION_PASS');
    mark('MATRIX_PASS');
  }catch(error){
    console.log('P8_REVIEWER_STATUS_PRIMARY_FAILURE='+classifyCatalogPrimaryFailure(error));throw error;
  }finally{
    try{if(began){
      const manifest=manifestNow(),rows=await db.getAll(...manifest.map(p=>db.doc(p)));
      const validated=validateReviewerStatusRows({seed,submissionSeed,groups,reviewerPaths,lookupPaths,planned,rows,
        readTimestamp:createLinkedFieldTimestampProviders({Timestamp,FieldValue}).readTimestamp,
        earliestSeconds,latestSeconds:Math.floor(Date.now()/1000)+2});
      assert.deepEqual(validated,manifest);
      for(let i=0;i<manifest.length;i++)if(rows[i].exists)await db.doc(manifest[i]).delete();
      assert.ok((await db.getAll(...manifest.map(p=>db.doc(p)))).every(r=>!r.exists));mark('FIXTURE_CLEANUP_PASS');
    }}finally{try{await db.terminate();}finally{await deleteApp(app);}}
  }
  mark('CLOSED_PASS');
});
