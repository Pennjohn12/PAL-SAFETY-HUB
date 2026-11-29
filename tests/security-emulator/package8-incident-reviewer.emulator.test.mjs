import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';

const projectId='demo-pal-package8-field-read-transactions';
const host=String(process.env.FIRESTORE_EMULATOR_HOST||'');
const enabled=host!=='';
if(enabled&&(host!=='127.0.0.1:8095'||process.env.GCLOUD_PROJECT!==projectId
  ||(process.env.GOOGLE_CLOUD_PROJECT&&process.env.GOOGLE_CLOUD_PROJECT!==projectId))){
  throw Error('P8_INCIDENT_REVIEWER_DEMO_GUARD_DENIED');
}
const hashes={
  'linked-field-snapshot-providers.js':'c40f921824174d5e1c0f2e30ae9a046cf8891a89cc87c7082f25cb70f432ae57',
  'linked-field-production-read-binding.js':'b0ae1eae034e93cf4f43a89b5e511f346121fb2f3d40d1e442cf3fd32437d315',
  'linked-field-firestore-authorization.js':'0329d25228c7859b8669111eb46c20281f098b7920714ffcbcc5c2ef18f89a66',
  'linked-field-facts-reader.js':'0ce4b82076617bd14ec5b25962c1aa57b57ad6a4b38fb50354b46045d0445ad8',
  'linked-identity-pair-projection.js':'227373e2b3519e4aacb215a08c6d539092245a182533a814ad813ccda819486e',
  'linked-field-authorization.js':'1aefedb6affd42ec78fc6127825a43c6a90fcdd2dbd5431c39671732c20c9156',
  'linked-field-request-contract.js':'1c1cf2eb1a0a4d5552201e648fb87d584e4461436550a36f70e06211b64af55c',
  'linked-field-form-payload.js':'66dfe5a5d605914be954bab584f73b15a99304f2d5e9154bb3b1a5ab54435a96',
  'linked-field-form-catalog.json':'2519926321780e1b35a9d491968a929195ac0ca847c740208fb9a40294f48b3a',
  'employee-link-policy.js':'13765bbf1f1030125309bbf114e689dfccdd10fe18a710b2afb2ac1cf86b417f',
  'linked-project-policy.js':'b8a5045c1468460387d25c9769371bf77eeb52136a827a42dd87991ea7f97bcd',
  'linked-field-submission-binding.js':'a989de651afc37b75ad27e523fa6a76edf1fd738623eab1d2c5a6e3ea21bb174',
  'linked-field-project-normalizer.js':'b0daa55e5a6b6500738f4a7aaf05262683a80ea521e41f0076cb6226b2b03b3e',
  'linked-field-submission-transaction.js':'1d0dddb0ff5d49e8a2a5a3d2985311ffb88c9b4c174ee22cbb767faddbdbd666',
  'linked-field-submission-production-binding.js':'1cf5554e1acd6d930651c40fc20a3dee8745a40d30d66cbfe373e3834c2b5148',
  'linked-field-completion-policy.js':'59059d6fa8e62836ba30b7044274a5acacf956edee227caac2205adf3ea88e3c',
  'linked-field-history-policy.js':'871360ddd27d72f4891685e326a2aa2e976dc8756b0cfc5397807ccddf65a3ae',
  'linked-field-history-transaction.js':'05f074b228bf90d4f49dbeb1f36ed297548823163812c00ad84829acec1913db',
  'linked-field-record-receipts.js':'8c295932a57de7a195bc341456467aa5994571bd3a0adf9dd9475222bb6d3673',
  'incident-reviewer-access.js':'948204966703d9a34e1dfa21c43711e8959bebe359491d38ca96b536b6237a2a',
  'incident-reviewer-production-binding.js':'3de550530d8b83b36267805c77182351139639c8c5b9d2af5a9ace878da7ad98',
  '../functions-employee-link/privileged-auth-policy.js':'6716c1fa0c75bdfb2bbb2b9adbe52915354f3fb2d54b927b5895804786135046'
};
const digest=value=>createHash('sha256').update(JSON.stringify(value),'utf8').digest('hex');

test('incident reviewer grants enforce fresh Admin MFA, atomic revocation and current history access',
  {skip:!enabled,timeout:75000},async()=>{
    for(const [name,sha] of Object.entries(hashes))assert.equal(createHash('sha256').update(fs.readFileSync(new URL('../../functions/'+name,import.meta.url))).digest('hex'),sha);
    const workspace='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-script-policy-3139c79-r03';
    const root=workspace+'/candidate',sdk=createRequire(root+'/package.json');
    assert.equal(JSON.parse(fs.readFileSync(root+'/node_modules/firebase-admin/package.json','utf8')).version,'14.5.0');
    function pin(file,sha){const real=fs.realpathSync(file),relative=path.relative(fs.realpathSync(workspace),real);
      assert.ok(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative));
      assert.equal(createHash('sha256').update(fs.readFileSync(real)).digest('hex'),sha);}
    pin(sdk.resolve('firebase-admin/app'),'8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b');
    pin(sdk.resolve('firebase-admin/firestore'),'6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98');
    const leaf=root+'/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
    pin(leaf+'timestamp.js','a35eced6e8aa077c5ffb54083b1815dd6a71b9f15ba9eb7fa5770316966e7f42');
    pin(leaf+'field-value.js','d4c79f4e605ff1d7068bceb1a1756454947151bcafcd39702a8cc81b73390212');
    const {initializeApp,deleteApp}=sdk('firebase-admin/app');
    const {getFirestore,Timestamp,FieldValue}=sdk('firebase-admin/firestore');
    const require=createRequire(import.meta.url);
    const {createLinkedFieldSubmissionProductionBinding:create}=require('../../functions/linked-field-submission-production-binding');
    const {snapshotLinkedFieldAuth:authHash,snapshotLinkedFieldEmployee:employeeHash}=require('../../functions/linked-field-snapshot-providers');
    const {createLinkedFieldHistoryTransaction}=require('../../functions/linked-field-history-transaction');
    const {createLinkedFieldTimestampProviders}=require('../../functions/linked-field-submission-production-binding');
    const {createIncidentReviewerProductionBinding}=require('../../functions/incident-reviewer-production-binding');
    const author='p8-review-author',peer='p8-review-peer',admin='p8-review-admin',project='p8-review-project';
    const auths=new Map(),seed=new Map();
    for(const uid of [author,peer]){
      const employeeId=uid+'-employee',auth={uid,email:uid+'@example.invalid',emailVerified:true,disabled:false};
      auths.set(uid,auth);const employee={id:employeeId,emailCanonical:auth.email,identityVersion:1};
      const link={authUid:uid,authEmailCanonical:auth.email,employeeId,intakeId:'',state:'active',version:3,
        authSnapshotHash:authHash(auth),employeeSnapshotHash:employeeHash(employee),creatorUid:'p8-review-office',approvingUid:admin,lockVersion:3};
      seed.set('users/'+uid,{uid,email:auth.email,accountState:'active',disabled:false});
      seed.set('employees/'+employeeId,employee);seed.set('employeeIdentityLinks/'+uid,link);
      seed.set('employeeIdentityClaims/'+employeeId,Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]])));
    }
    seed.set('users/'+admin,{uid:admin,email:admin+'@example.invalid',role:'admin',accessLevel:'admin',accountState:'active',disabled:false});
    seed.set('projects/'+project,{status:'active',memberUids:[author,peer],foremanUids:[]});
    const now=2000000000;
    auths.set(admin,{uid:admin,email:admin+'@example.invalid',emailVerified:true,disabled:false,tokensValidAfterTime:new Date((now-100)*1000).toISOString(),
      multiFactor:{enrolledFactors:[{uid:'synthetic-factor',factorId:'phone'}]}});
    const session={auth:{uid:admin,token:{email:admin+'@example.invalid',email_verified:true,auth_time:now-10,iat:now-5,
      firebase:{sign_in_second_factor:'phone',second_factor_identifier:'synthetic-factor'}}}};
    const submissionOp=digest(['linked-field-submission-v1','operation',author,'p8-review-incident-key']);
    const selector={projectId:project,submissionId:'s_'+submissionOp};
    const grantId=digest(['incident-reviewer-access-v1','grant',project,selector.submissionId,peer]);
    const keys=['p8-review-grant-key','p8-review-revoke-key','p8-review-regrant-key-a','p8-review-regrant-key-b'];
    const opId=key=>digest(['incident-reviewer-access-v1','operation',admin,key]);
    const trio=['projects/'+project+'/fieldForms/'+selector.submissionId,'employeeFieldSubmissionOperations/'+submissionOp,'employeeFieldSubmissionAudits/'+submissionOp];
    const grantPath='incidentReviewerGrants/'+grantId;
    const receipts=keys.flatMap(key=>['incidentReviewerOperations/'+opId(key),'incidentReviewerAudits/'+opId(key)]);
    const manifest=[...seed.keys(),...trio,grantPath,...receipts];
    assert.equal(manifest.length,22);assert.equal(new Set(manifest).size,22);
    const app=initializeApp({projectId},'pal-p8-incident-reviewer-demo'),db=getFirestore(app);
    const authApi={getUser:async uid=>{assert.ok(auths.has(uid));return structuredClone(auths.get(uid));}};
    const writer=create({db,authApi,Timestamp,FieldValue});
    const reviewer=createIncidentReviewerProductionBinding({db,authApi,Timestamp,FieldValue,now:()=>now});
    const base={action:'grant',...selector,reviewerUid:peer,expectedVersion:0,correlationId:'p8-review-correlation',idempotencyKey:keys[0]};
    const change=patch=>reviewer.execute({...base,...patch},session);
    const denied=p=>assert.rejects(p,/INCIDENT_REVIEWER_ACCESS_DENIED/),readDenied=p=>assert.rejects(p,/LINKED_FIELD_READ_DENIED/);
    let began=false,collision=false;
    // Validate the complete known manifest before deleting anything. A colliding
    // pre-existing path is never owned; no broad scans, recursive or bulk delete.
    async function validateOwned(p,data){
      assert.ok(manifest.includes(p));
      if(seed.has(p)){
        const expected=seed.get(p);
        if(p==='users/'+admin&&data.role==='office')assert.deepEqual(data,{...expected,role:'office',accessLevel:'office'});
        else assert.deepEqual(data,expected);return;
      }
      if(trio.includes(p)){assert.equal(data.schemaVersion,'linked-field-submission-v1');assert.equal(data.operationId,submissionOp);
        assert.equal(p===trio[2]?data.submissionId:'s_'+data.operationId,selector.submissionId);return;}
      if(p===grantPath){assert.equal(data.schemaVersion,'incident-reviewer-access-v1');assert.equal(data.grantId,grantId);
        assert.equal(data.projectId,project);assert.equal(data.submissionId,selector.submissionId);assert.equal(data.reviewerUid,peer);assert.equal(data.changedBy,admin);
        assert.equal(data.reviewerEmployeeId,peer+'-employee');assert.equal(data.reviewerLinkVersion,3);
        assert.ok(keys.some(key=>opId(key)===data.operationId));return;}
      const id=p.split('/')[1];assert.ok(keys.some(key=>opId(key)===id));
      if(collision&&p==='incidentReviewerAudits/'+opId(keys[2])&&data.syntheticCollision===true){assert.deepEqual(data,{syntheticCollision:true});return;}
      assert.equal(data.schemaVersion,'incident-reviewer-access-v1');assert.equal(data.operationId,id);
      if(p.startsWith('incidentReviewerOperations/')){assert.equal(data.request.actorUid,admin);assert.equal(data.request.reviewerUid,peer);
        assert.equal(data.request.projectId,project);assert.equal(data.request.submissionId,selector.submissionId);}
      else assert.equal(data.grantId,grantId);
    }
    try{
      assert.ok((await db.getAll(...manifest.map(p=>db.doc(p)))).every(s=>!s.exists));began=true;
      const batch=db.batch();for(const [p,r] of seed)batch.create(db.doc(p),r);await batch.commit();
      await writer.submit({projectId:project,formType:'incident-report',boundedFormPayload:{incident_description:'Synthetic private incident'},
        correlationId:'p8-review-submission',idempotencyKey:'p8-review-incident-key'},author,'incident-report');
      const before=(await db.getAll(...trio.map(p=>db.doc(p)))).map(s=>s.data());
      await readDenied(reviewer.get(selector,peer));
      await denied(change({reviewerUid:admin}));
      const stale={auth:{...session.auth,token:{...session.auth.token,auth_time:now-301}}};
      await denied(reviewer.execute(base,stale));
      await db.doc('users/'+admin).update({role:'office',accessLevel:'office'});await denied(change({}));
      await db.doc('users/'+admin).set(seed.get('users/'+admin));
      const first=await change({});assert.equal(first.version,1);
      const saved=(await db.doc('incidentReviewerAudits/'+opId(keys[0])).get()).data();
      assert.equal((await reviewer.get(selector,peer)).status,'needs-review');
      assert.equal((await db.doc(grantPath).get()).data().state,'active');
      assert.deepEqual(await change({}),first);assert.deepEqual((await db.doc('incidentReviewerAudits/'+opId(keys[0])).get()).data(),saved);
      await change({action:'revoke',expectedVersion:1,idempotencyKey:keys[1]});
      await readDenied(reviewer.get(selector,peer));
      assert.deepEqual(await change({}),first);assert.equal((await db.doc(grantPath).get()).data().state,'revoked');
      // Real Firestore create collision must roll back the entire pending change.
      const collisionPath='incidentReviewerAudits/'+opId(keys[2]);
      await db.doc(collisionPath).create({syntheticCollision:true});collision=true;
      await denied(change({expectedVersion:2,idempotencyKey:keys[2]}));
      assert.equal((await db.doc(grantPath).get()).data().state,'revoked');
      assert.equal((await db.doc('incidentReviewerOperations/'+opId(keys[2])).get()).exists,false);
      assert.deepEqual((await db.doc(collisionPath).get()).data(),{syntheticCollision:true});await db.doc(collisionPath).delete();collision=false;
      // Actual concurrent callbacks contend on the same grant version.
      const raced=await Promise.allSettled(keys.slice(2).map(key=>change({expectedVersion:2,idempotencyKey:key})));
      assert.equal(raced.filter(r=>r.status==='fulfilled').length,1);
      const winner=keys[2+raced.findIndex(r=>r.status==='fulfilled')],loser=keys[2+raced.findIndex(r=>r.status==='rejected')];
      assert.equal((await db.doc(grantPath).get()).data().version,3);
      for(const ns of ['incidentReviewerOperations','incidentReviewerAudits'])assert.equal((await db.doc(ns+'/'+opId(loser)).get()).exists,false);
      assert.equal((await db.doc('incidentReviewerOperations/'+opId(winner)).get()).data().result.version,3);
      assert.equal((await reviewer.get(selector,peer)).status,'needs-review');
      await db.doc('incidentReviewerAudits/'+opId(winner)).update({adminHash:'0'.repeat(64)});
      await readDenied(reviewer.get(selector,peer));
      // The corrupted owned audit remains negative evidence until validated
      // exact cleanup. No repair path is added to the application.
      assert.deepEqual((await db.getAll(...trio.map(p=>db.doc(p)))).map(s=>s.data()),before);
      process.stdout.write('P8_INCIDENT_REVIEWER_MATRIX_PASS\n');
    }finally{
      try{
        if(began){
          const snapshots=await db.getAll(...manifest.map(p=>db.doc(p)));
          for(let i=0;i<manifest.length;i++)if(snapshots[i].exists)await validateOwned(manifest[i],snapshots[i].data());
          for(let i=0;i<manifest.length;i++)if(snapshots[i].exists)await db.doc(manifest[i]).delete();
          assert.ok((await db.getAll(...manifest.map(p=>db.doc(p)))).every(s=>!s.exists));
          process.stdout.write('P8_INCIDENT_REVIEWER_FIXTURE_CLEANUP_PASS\n');
        }
      }finally{await deleteApp(app);}
    }
  });
