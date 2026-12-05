import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
const require=createRequire(import.meta.url);
const {createDailySafetyRevisionSignerAuthorization:create}=require('../functions/daily-safety-revision-signer-authorization.js');
const {prepareDailySafetyRevisionSignoff:plan}=require('../functions/daily-safety-revision-signoff-policy.js');
const denied={code:'permission-denied',message:'Daily safety signoff is unavailable.'};
function setup(kind='attendee'){
  const f=fixture();let mode='enabled',clock=1000;
  f.auth.tokensValidAfterTime=new Date(900000).toISOString();
  Object.assign(f.docs.get('users/auth-1'),{role:kind==='supervisor'?'foreman':'employee',accessLevel:kind==='supervisor'?'foreman':'employee'});
  if(kind==='supervisor')f.docs.get('projects/project-1').foremanUids=['auth-1'];
  const auth={uid:'auth-1',token:{email:f.auth.email,email_verified:true,auth_time:990,iat:995,exp:1200}};
  const revision={revisionId:'r_'+'a'.repeat(64),projectId:'project-1',parentFingerprint:'b'.repeat(64),formKey:'daily-safety-meeting',
    documentData:{notes:'Revised',supervisor_printed_name:'Display label only',supervisor_signature:'',supervisor_date:'',signIns:[{printName:'Synthetic attendee',signature:''}]}};
  const context={revision,slotId:kind==='supervisor'?'supervisor':'attendee:0',slotBinding:kind==='supervisor'?null:{
    projectId:'project-1',revisionFingerprint:plan(revision).revisionFingerprint,slotId:'attendee:0',authUid:'auth-1',employeeId:'employee-1',linkVersion:2}};
  const options={db:f.options.db,authApi:f.options.authApi,now:()=>clock,readActivationMode:()=>mode},reader=create(options);
  const run=()=>f.options.db.runTransaction(tx=>reader.authorizeInTransaction(tx,auth,context),{maxAttempts:3});
  return {...f,authRequest:auth,context,reader,options,run,setMode:v=>mode=v,setClock:v=>clock=v};
}
test('assigned Foreman supervisor eligibility uses current profile/project not display label or author role',async()=>{
  const f=setup('supervisor'),result=await f.run();assert.equal(result.allowed,true);assert.equal(result.slotId,'supervisor');
  assert.equal(result.actorUid,'auth-1');assert.equal(result.employeeId,null);assert.equal(result.authorizesCompletion,false);
  assert.equal(f.counts().commits,0);
});
test('supervisor refuses Employee Office Admin mismatched role and member-only Foreman',async()=>{
  for(const mutate of [f=>Object.assign(f.docs.get('users/auth-1'),{role:'office',accessLevel:'office'}),
    f=>Object.assign(f.docs.get('users/auth-1'),{role:'admin',accessLevel:'admin'}),
    f=>Object.assign(f.docs.get('users/auth-1'),{role:'employee',accessLevel:'employee'}),
    f=>f.docs.get('users/auth-1').accessLevel='admin',f=>f.docs.get('projects/project-1').foremanUids=[]]){
    const f=setup('supervisor');mutate(f);await assert.rejects(f.run(),denied);
  }
});
test('exact reciprocal current linked account can sign only its bound attendee slot within this transaction',async()=>{
  const f=setup(),result=await f.run();assert.equal(result.allowed,true);assert.equal(result.employeeId,'employee-1');
  assert.equal(result.linkVersion,2);assert.equal(result.authorizesCompletion,false);assert.equal(f.counts().commits,0);
});
test('unresolved names stay held even when display name or email matches an active account',async()=>{
  const f=setup();f.context.slotBinding=null;f.context.revision.documentData.signIns[0].printName=f.auth.email;
  assert.deepEqual(await f.run(),{allowed:false,status:'held-unresolved-signer',authorizesCompletion:false});
  assert.equal(f.counts().commits,0);
});
test('different account employee link version revision project or slot binding never grants proxy signing',async()=>{
  for(const patch of [{authUid:'someone-else'},{employeeId:'another-employee'},{linkVersion:3},{projectId:'project-other'},
    {revisionFingerprint:'0'.repeat(64)},{slotId:'attendee:1'}]){
    const f=setup();Object.assign(f.context.slotBinding,patch);await assert.rejects(f.run(),denied);
  }
});
test('revoked locked self-approved inconsistent or missing reciprocal link refuses',async()=>{
  for(const mutate of [f=>f.docs.delete('employeeIdentityClaims/employee-1'),f=>f.docs.get('employeeIdentityLinks/auth-1').state='revoked',
    f=>f.docs.get('employeeIdentityLinks/auth-1').operationLock='busy',f=>f.docs.get('employeeIdentityLinks/auth-1').creatorUid='auth-1',
    f=>f.docs.get('employeeIdentityClaims/employee-1').version=3]){
    const f=setup();mutate(f);await assert.rejects(f.run(),denied);
  }
});
test('duplicate employee UID or employee links and changed employee/Auth snapshots deny',async()=>{
  for(const mutate of [f=>f.docs.set('employees/duplicate',{...f.docs.get('employees/employee-1'),id:'duplicate'}),
    f=>f.docs.set('employeeIdentityLinks/duplicate',{...f.docs.get('employeeIdentityLinks/auth-1')}),
    f=>f.docs.get('employees/employee-1').identityVersion++,f=>f.auth.email='other@example.invalid']){
    const f=setup();mutate(f);await assert.rejects(f.run(),denied);
  }
});
test('profile inactivity locks project removal or disabled live Auth deny for either signer kind',async()=>{
  for(const kind of ['attendee','supervisor'])for(const mutate of [f=>f.docs.get('users/auth-1').disabled=true,
    f=>f.docs.get('users/auth-1').factorOperationLock='busy',f=>f.docs.get('projects/project-1').status='inactive',
    f=>Object.assign(f.docs.get('projects/project-1'),{memberUids:[],foremanUids:[]}),f=>f.auth.disabled=true]){
    const f=setup(kind);mutate(f);await assert.rejects(f.run(),denied);
  }
});
test('expired revoked or unverified sessions refuse without ordinary-user MFA invention',async()=>{
  for(const mutate of [f=>f.setClock(1201),f=>f.auth.tokensValidAfterTime=new Date(999000).toISOString(),
    f=>f.auth.emailVerified=false,f=>f.authRequest.token.email_verified=false]){
    const f=setup();mutate(f);await assert.rejects(f.run(),denied);
  }
  assert.equal((await setup().run()).allowed,true);
});
test('incomplete mismatched intake provenance denies rather than treating it as no intake',async()=>{
  for(const mutate of [f=>{},f=>f.docs.set('newHireIntakes/intake-1',{id:'other',emailCanonical:f.auth.email}),
    f=>{f.docs.set('newHireIntakes/intake-1',{id:'intake-1',emailCanonical:f.auth.email});f.docs.set('newHireIntakes/duplicate',{id:'duplicate',emailCanonical:f.auth.email});}]){
    const f=setup();f.docs.get('employeeIdentityLinks/auth-1').intakeId='intake-1';mutate(f);await assert.rejects(f.run(),denied);
  }
  const valid=setup();valid.docs.get('employeeIdentityLinks/auth-1').intakeId='intake-1';
  valid.docs.set('newHireIntakes/intake-1',{id:'intake-1',emailCanonical:valid.auth.email});assert.equal((await valid.run()).allowed,true);
});
test('activation withdrawal or live account revocation during reader awaits denies fixed without writes',async()=>{
  for(const kind of ['attendee','supervisor'])for(const action of [f=>f.setMode('disabled'),f=>f.auth.disabled=true]){
    const f=setup(kind);let reads=0;const original=f.options.authApi.getUser;
    const reader=create({...f.options,authApi:{getUser:async uid=>{const row=await original(uid);if(++reads===1)action(f);return row;}}});
    await assert.rejects(f.options.db.runTransaction(tx=>reader.authorizeInTransaction(tx,f.authRequest,f.context),{maxAttempts:3}),denied);
    assert.equal(f.counts().commits,0);
  }
});
test('context copied before awaits; getters rejected without execution and disabled factory dispatch reads nothing',async()=>{
  const f=setup(),p=f.run();f.context.slotBinding.employeeId='changed';assert.equal((await p).employeeId,'employee-1');
  let reads=0;const g=setup();Object.defineProperty(g.context.slotBinding,'employeeId',{enumerable:true,get(){reads++;throw Error('PRIVATE');}});
  await assert.rejects(g.run(),denied);assert.equal(reads,0);
  const h=setup();h.setMode('disabled');await assert.rejects(h.run(),denied);assert.equal(h.counts().authReads,0);
});
test('every transaction retry rereads live Auth exact project assignment and current reciprocal link version',async()=>{
  for(const [kind,mutate]of [['supervisor',f=>f.docs.get('projects/project-1').foremanUids=[]],
    ['attendee',f=>f.auth.disabled=true],['attendee',f=>f.setMode('disabled')],['attendee',f=>{
      f.docs.get('employeeIdentityLinks/auth-1').version=3;f.docs.get('employeeIdentityClaims/employee-1').version=3;
    }]]){
    const f=setup(kind);f.onCommit(()=>mutate(f));await assert.rejects(f.run(),denied);assert.equal(f.counts().commits,0);
    assert.equal(f.counts().attempts,2);
  }
});
