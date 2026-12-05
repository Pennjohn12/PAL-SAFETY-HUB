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
  throw Error('P8_FIELD_SUBMISSION_DEMO_GUARD_DENIED');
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
  'linked-field-completion-policy.js':'59059d6fa8e62836ba30b7044274a5acacf956edee227caac2205adf3ea88e3c'
};
const digest=value=>createHash('sha256').update(JSON.stringify(value),'utf8').digest('hex');

test('atomic linked field submission uses actual Firestore creates, contention, replay and rollback',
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
    const uid='p8-submit-auth-1',employeeId='p8-submit-employee-1',intakeId='p8-submit-intake-1',project='p8-submit-project-1';
    const auth={uid,email:'submit@example.invalid',emailVerified:true,disabled:false};
    const employee={id:employeeId,emailCanonical:auth.email,identityVersion:1};
    const link={authUid:uid,authEmailCanonical:auth.email,employeeId,intakeId,state:'active',version:2,
      authSnapshotHash:authHash(auth),employeeSnapshotHash:employeeHash(employee),creatorUid:'p8-submit-office-1',approvingUid:'p8-submit-admin-2',lockVersion:2};
    const claim=Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]]));
    const seed=new Map([
      ['users/'+uid,{uid,email:auth.email,accountState:'active',disabled:false}],['employeeIdentityLinks/'+uid,link],
      ['employeeIdentityClaims/'+employeeId,claim],['employees/'+employeeId,employee],
      ['newHireIntakes/'+intakeId,{id:intakeId,emailCanonical:auth.email}],
      ['projects/'+project,{status:'active',memberUids:[uid],foremanUids:[]}]
    ]);
    const keys=['p8-submit-final-1','p8-submit-draft-1','p8-submit-incident-1','p8-submit-conflict-1','p8-submit-collision-1','p8-submit-retry-1'];
    const paths=key=>{
      const id=digest(['linked-field-submission-v1','operation',uid,key]);
      return ['projects/'+project+'/fieldForms/s_'+id,'employeeFieldSubmissionOperations/'+id,'employeeFieldSubmissionAudits/'+id];
    };
    const manifest=[...seed.keys(),...keys.flatMap(paths)];assert.equal(manifest.length,24);assert.equal(new Set(manifest).size,24);
    const owned=new Set(),app=initializeApp({projectId},'pal-p8-field-submission-demo'),db=getFirestore(app);
    const catalog=require('../../functions/linked-field-form-catalog.json');
    const finalPayload={date:'2026-10-24',inspector_name:'Synthetic Inspector',inspector_signature:'Synthetic Signer',attestation_confirmed:'yes',location:'Synthetic'};
    const answers=Object.entries(catalog.forms['scaffold-checklist']).filter(([,r])=>r.kind==='radio');assert.equal(answers.length,25);
    for(const [key] of answers)finalPayload[key]='Yes';finalPayload[answers[0][0]]='No';
    const body=key=>({projectId:project,formType:'scaffold-checklist',boundedFormPayload:{...finalPayload},correlationId:'p8-submit-correlation-1',idempotencyKey:key});
    let authReads=0;
    const authApi={getUser:async requested=>{assert.equal(requested,uid);authReads++;return {...auth};}};
    // Actual approved minimum completion policy is fixed inside the production
    // binding. Auth remains fake; this is not a live signature/legal validation.
    const bind=database=>create({db:database,authApi,Timestamp,FieldValue});
    const adapter=bind(db),denies=promise=>assert.rejects(promise,/LINKED_FIELD_SUBMISSION_DENIED/);
    async function absent(key){assert.ok((await db.getAll(...paths(key).map(p=>db.doc(p)))).every(s=>!s.exists));}
    async function rows(key){return (await db.getAll(...paths(key).map(p=>db.doc(p)))).map(s=>{assert.ok(s.exists);return s.data();});}
    async function tracked(adapter,request,intent){const result=await adapter.submit(request,uid,intent);
      assert.equal(result.submissionId,paths(request.idempotencyKey)[0].split('/').at(-1));
      for(const p of paths(request.idempotencyKey))owned.add(p);return result;}
    try{
      assert.ok((await db.getAll(...manifest.map(p=>db.doc(p)))).every(s=>!s.exists));
      const batch=db.batch();for(const [p,row] of seed)batch.create(db.doc(p),row);await batch.commit();for(const p of seed.keys())owned.add(p);
      for(const patch of [{boundedFormPayload:{}},{boundedFormPayload:{...finalPayload,attestation_confirmed:'no'}},
        {boundedFormPayload:{...finalPayload,[answers[0][0]]:'NA'}},
        {boundedFormPayload:{...finalPayload,inspector_signature:''}}]){
        await denies(adapter.submit({...body(keys[0]),...patch},uid,'final'));await absent(keys[0]);
      }
      const finalResults=await Promise.all([tracked(adapter,body(keys[0]),'final'),tracked(adapter,body(keys[0]),'final')]);
      assert.deepEqual(finalResults[0],finalResults[1]);assert.equal(finalResults[0].status,'completed-with-defects');
      const original=await rows(keys[0]);assert.ok(original.every(r=>r.createdAt instanceof Timestamp));
      assert.deepEqual(original[0].attestation,{policyVersion:'inspection-completion-v1',kind:'typed-name',field:'inspector_signature',
        typedName:'Synthetic Signer',confirmed:true,actorUid:uid,timeSource:'submission.createdAt'});
      assert.ok(!JSON.stringify(original[2]).includes('Synthetic Signer'));
      assert.deepEqual(await adapter.submit(body(keys[0]),uid,'final'),finalResults[0]);assert.deepEqual(await rows(keys[0]),original);
      await denies(adapter.submit({...body(keys[0]),boundedFormPayload:{...finalPayload,location:'Different'}},uid,'final'));
      const draft=await tracked(adapter,{...body(keys[1]),boundedFormPayload:{}},'draft');assert.equal(draft.status,'draft');
      assert.ok(!Object.hasOwn((await rows(keys[1]))[0],'attestation'));
      await denies(adapter.submit(body(keys[1]),uid,'final'));
      for(const [field,value] of [['reviewed_by','Synthetic purported reviewer'],['reviewed_date','2026-10-24'],['ehs_signature','Synthetic purported signature'],['ehs_date','2026-10-24']]){
        await denies(adapter.submit({...body(keys[2]),formType:'incident-report',boundedFormPayload:{incident_description:'Initial synthetic report',[field]:value}},uid,'incident-report'));await absent(keys[2]);
      }
      await denies(adapter.submit({...body(keys[2]),formType:'incident-report',boundedFormPayload:{incident_description:' '}},uid,'incident-report'));await absent(keys[2]);
      const incident=await tracked(adapter,{...body(keys[2]),formType:'incident-report',boundedFormPayload:{incident_description:'Initial synthetic report'}},'incident-report');assert.equal(incident.status,'needs-review');
      const competing=await Promise.allSettled([tracked(adapter,body(keys[3]),'final'),tracked(adapter,{...body(keys[3]),boundedFormPayload:{...finalPayload,location:'Other'}},'final')]);
      assert.equal(competing.filter(r=>r.status==='fulfilled').length,1);assert.equal(competing.filter(r=>r.status==='rejected').length,1);await rows(keys[3]);
      // Deliberately stage a create of an already-existing OWNED fixture to force
      // a real server commit precondition failure after all three creates stage.
      const collisionDb={doc:p=>db.doc(p),collection:p=>db.collection(p),runTransaction:(callback,options)=>db.runTransaction(tx=>callback({get:ref=>tx.get(ref),create:(ref,data)=>{
        tx.create(ref,data);if(ref.path.startsWith('employeeFieldSubmissionAudits/'))tx.create(db.doc('users/'+uid),{syntheticCollision:true});
      }}),options)};
      await denies(bind(collisionDb).submit(body(keys[4]),uid,'final'));await absent(keys[4]);assert.deepEqual((await db.doc('users/'+uid).get()).data(),seed.get('users/'+uid));
      // Deliberate ABORTED tests actual SDK retry, not a natural predicate race.
      let attempts=0;const beforeReads=authReads;
      const retryDb={doc:p=>db.doc(p),collection:p=>db.collection(p),runTransaction:(callback,options)=>db.runTransaction(async tx=>{
        attempts++;const result=await callback(tx);if(attempts===1){auth.disabled=true;throw Object.assign(Error('SYNTHETIC_ABORT'),{code:10});}return result;
      },options)};
      await denies(bind(retryDb).submit(body(keys[5]),uid,'final'));assert.equal(attempts,2);assert.equal(authReads-beforeReads,2);await absent(keys[5]);auth.disabled=false;
      const auditRef=db.doc(paths(keys[0])[2]);await auditRef.update({result:'forged-approved'});
      await denies(adapter.submit(body(keys[0]),uid,'final'));await auditRef.set(original[2]);
      const submissionRef=db.doc(paths(keys[0])[0]);
      await submissionRef.update({'attestation.actorUid':'forged-actor'});
      await denies(adapter.submit(body(keys[0]),uid,'final'));await submissionRef.set(original[0]);
      await db.doc('projects/'+project).update({memberUids:[]});await denies(adapter.submit(body(keys[0]),uid,'final'));
      assert.deepEqual(await rows(keys[0]),original);
      process.stdout.write('P8_FIELD_SUBMISSION_MATRIX_PASS\n');
    }finally{
      try{
        for(const p of owned){assert.ok(manifest.includes(p));await db.doc(p).delete();}
        assert.ok((await db.getAll(...manifest.map(p=>db.doc(p)))).every(s=>!s.exists));
        process.stdout.write('P8_FIELD_SUBMISSION_FIXTURE_CLEANUP_PASS\n');
      }finally{await deleteApp(app);}
    }
  });
