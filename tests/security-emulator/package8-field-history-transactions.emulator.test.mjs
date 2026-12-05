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
  throw Error('P8_FIELD_HISTORY_DEMO_GUARD_DENIED');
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
  'linked-field-record-receipts.js':'8c295932a57de7a195bc341456467aa5994571bd3a0adf9dd9475222bb6d3673'
};
const digest=value=>createHash('sha256').update(JSON.stringify(value),'utf8').digest('hex');

test('linked field history enforces reporter privacy, explicit reviewer decisions and fresh canonical reads',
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
    const catalog=require('../../functions/linked-field-form-catalog.json');
    const author='p8-history-author',peer='p8-history-peer',project='p8-history-project';
    const auths=new Map(),seed=new Map();
    for(const uid of [author,peer]){
      const employeeId=uid+'-employee',auth={uid,email:uid+'@example.invalid',emailVerified:true,disabled:false};
      auths.set(uid,auth);const employee={id:employeeId,emailCanonical:auth.email,identityVersion:1};
      const link={authUid:uid,authEmailCanonical:auth.email,employeeId,intakeId:'',state:'active',version:3,
        authSnapshotHash:authHash(auth),employeeSnapshotHash:employeeHash(employee),creatorUid:'p8-history-office',approvingUid:'p8-history-admin',lockVersion:3};
      seed.set('users/'+uid,{uid,email:auth.email,accountState:'active',disabled:false,role:uid===peer?'admin':'employee'});
      seed.set('employees/'+employeeId,employee);seed.set('employeeIdentityLinks/'+uid,link);
      seed.set('employeeIdentityClaims/'+employeeId,Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]])));
    }
    seed.set('projects/'+project,{status:'active',memberUids:[author,peer],foremanUids:[]});
    const keys=['p8-history-incident-1','p8-history-inspection-1','p8-history-draft-1'];
    const paths=key=>{const id=digest(['linked-field-submission-v1','operation',author,key]);
      return ['projects/'+project+'/fieldForms/s_'+id,'employeeFieldSubmissionOperations/'+id,'employeeFieldSubmissionAudits/'+id];};
    const manifest=[...seed.keys(),...keys.flatMap(paths)];assert.equal(manifest.length,18);assert.equal(new Set(manifest).size,18);
    const app=initializeApp({projectId},'pal-p8-field-history-demo'),db=getFirestore(app),owned=new Set();
    let authReads=0,reviewerCalls=0,permit=false;
    const authApi={getUser:async uid=>{assert.ok(auths.has(uid));authReads++;return {...auths.get(uid)};}};
    const writer=create({db,authApi,Timestamp,FieldValue});
    const timestamps=createLinkedFieldTimestampProviders({Timestamp,FieldValue});
    const history=(database,provider=null)=>createLinkedFieldHistoryTransaction({db:database,authApi,readTimestamp:timestamps.readTimestamp,readIncidentReviewerDecision:provider});
    const unprivileged=history(db);
    const reviewer=history(db,async(selector,tx)=>{
      reviewerCalls++;assert.deepEqual(selector,{actorUid:peer,projectId:project,submissionId:paths(keys[0])[0].split('/').at(-1),action:'incident-read'});
      assert.equal(typeof tx.get,'function');return {allowed:permit,...selector};
    });
    const request=key=>({projectId:project,submissionId:paths(key)[0].split('/').at(-1)});
    const denies=p=>assert.rejects(p,/LINKED_FIELD_READ_DENIED/);
    const body=(key,formType,payload)=>({projectId:project,formType,boundedFormPayload:payload,correlationId:'p8-history-correlation',idempotencyKey:key});
    const inspection={date:'2026-10-25',inspector_name:'Synthetic Inspector',inspector_signature:'Synthetic Signer',attestation_confirmed:'yes'};
    const answers=Object.entries(catalog.forms['scaffold-checklist']).filter(([,r])=>r.kind==='radio');assert.equal(answers.length,25);
    for(const [key] of answers)inspection[key]='Yes';inspection[answers[0][0]]='No';
    async function rows(){return (await db.getAll(...keys.flatMap(paths).map(p=>db.doc(p)))).map(s=>{assert.ok(s.exists);return s.data();});}
    async function write(key,formType,payload,intent){await writer.submit(body(key,formType,payload),author,intent);for(const p of paths(key))owned.add(p);}
    try{
      assert.ok((await db.getAll(...manifest.map(p=>db.doc(p)))).every(s=>!s.exists));
      const batch=db.batch();for(const [p,r] of seed)batch.create(db.doc(p),r);await batch.commit();for(const p of seed.keys())owned.add(p);
      await write(keys[0],'incident-report',{incident_description:'Synthetic confidential incident'},'incident-report');
      await write(keys[1],'scaffold-checklist',inspection,'final');await write(keys[2],'scaffold-checklist',{},'draft');
      const before=await rows();
      const own=await unprivileged.get(request(keys[0]),author);assert.equal(own.status,'needs-review');
      assert.equal(own.documentData.incident_description,'Synthetic confidential incident');
      assert.deepEqual(own.createdAt,{seconds:before[0].createdAt.seconds,nanoseconds:before[0].createdAt.nanoseconds});
      assert.ok(!JSON.stringify(own).includes('requestFingerprint'));
      const audit=db.doc(paths(keys[0])[2]),operation=db.doc(paths(keys[0])[1]);
      await audit.update({actorHash:'0'.repeat(64)});await denies(unprivileged.get(request(keys[0]),author));await audit.set(before[2]);
      await operation.update({'result.status':'approved'});await denies(unprivileged.get(request(keys[0]),author));await operation.set(before[1]);
      await denies(unprivileged.get(request(keys[0]),peer));await denies(reviewer.get(request(keys[0]),peer));
      permit=true;assert.equal((await reviewer.get(request(keys[0]),peer)).status,'needs-review');
      permit=false;await denies(reviewer.get(request(keys[0]),peer));assert.equal(reviewerCalls,3);
      const wrong=history(db,async selector=>({allowed:true,...selector,actorUid:author}));
      await denies(wrong.get(request(keys[0]),peer));
      assert.equal((await unprivileged.get(request(keys[1]),peer)).status,'completed-with-defects');
      assert.equal((await unprivileged.get(request(keys[2]),author)).status,'draft');await denies(reviewer.get(request(keys[2]),peer));
      await denies(unprivileged.get({...request(keys[0]),actorUid:author},author));
      await denies(unprivileged.get({...request(keys[0]),projectId:'p8-history-other'},author));
      // Injected ABORTED qualifies actual SDK retry/fresh Auth, not a natural race.
      let attempts=0;const beforeAuth=authReads;
      const retryDb={doc:p=>db.doc(p),collection:p=>db.collection(p),runTransaction:(callback,options)=>db.runTransaction(async tx=>{
        attempts++;const result=await callback(tx);if(attempts===1){auths.get(author).disabled=true;throw Object.assign(Error('SYNTHETIC_ABORT'),{code:10});}return result;
      },options)};
      await denies(history(retryDb).get(request(keys[0]),author));assert.equal(attempts,2);assert.equal(authReads-beforeAuth,2);auths.get(author).disabled=false;
      permit=true;await db.doc('projects/'+project).update({memberUids:[author]});await denies(reviewer.get(request(keys[0]),peer));
      await db.doc('projects/'+project).update({memberUids:[author,peer]});
      assert.deepEqual(await rows(),before);
      process.stdout.write('P8_FIELD_HISTORY_MATRIX_PASS\n');
    }finally{
      try{
        for(const p of owned){assert.ok(manifest.includes(p));await db.doc(p).delete();}
        assert.ok((await db.getAll(...manifest.map(p=>db.doc(p)))).every(s=>!s.exists));
        process.stdout.write('P8_FIELD_HISTORY_FIXTURE_CLEANUP_PASS\n');
      }finally{await deleteApp(app);}
    }
  });
