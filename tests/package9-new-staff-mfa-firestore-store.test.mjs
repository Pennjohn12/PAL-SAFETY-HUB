import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
const require=createRequire(import.meta.url);
const invite=require('../functions-account-admin/privileged-role-setup-invitation-policy.js');
const {createNewStaffMfaCompletionFirestoreStore}=require(
  '../functions-account-admin/new-staff-mfa-completion-firestore-store.js');
const T=1_800_000_000,B='b'.repeat(64),C='c'.repeat(64);
const issuer={uid:'admin-demo',email:'admin@example.test',role:'admin',
  factorType:'phone',factorUid:'admin-phone',authTime:T-90,ageSeconds:90};
const issuerCurrent={uid:'admin-demo',role:'admin',accessLevel:'admin',accountState:'active',
  profileDisabled:false,authDisabled:false,emailVerified:true};
const target={uid:'staff-demo',email:'staff@example.test',role:'employee',
  accessLevel:'employee',accountState:'active',profileDisabled:false,
  authUid:'staff-demo',authEmail:'staff@example.test',authDisabled:false,
  emailVerified:true,authCreatedAt:T-100,enrolledFactors:[]};
const provenance={uid:target.uid,authCreatedAt:target.authCreatedAt,markerId:B,neverEnrolled:true};
const stored=invite.issueInvitation({issuer,issuerCurrent,target,provenance,
  intendedRole:'office',idempotencyKey:'store_demo_123456',now:T}).nextRecord;
const A=stored.invitationId;
const invitation=`staffSetupInvitations/${A}`,audit=`staffSetupAudit/${A}_3`;
const denied=error=>error?.code==='permission-denied';

function fakeFirestore({retryOnce=false}={}){
  const docs=new Map([[invitation,structuredClone(stored)]]);
  const nativeGets=[],nativeWrites=[];
  let callbacks=0;
  const run=async(callback,commit)=>{
    callbacks++;
    const writes=[];
    const tx={
      get:async ref=>{nativeGets.push(ref.path);
        return {exists:docs.has(ref.path),data:()=>structuredClone(docs.get(ref.path))};},
      update:(ref,value)=>{nativeWrites.push(['update',ref.path]);
        writes.push(['update',ref.path,structuredClone(value)]);},
      create:(ref,value)=>{nativeWrites.push(['create',ref.path]);
        writes.push(['create',ref.path,structuredClone(value)]);}
    };
    const result=await callback(tx);
    if(!commit)return result;
    for(const [kind,path] of writes){
      if(kind==='update'&&!docs.has(path))throw Error('missing update');
      if(kind==='create'&&docs.has(path))throw Error('duplicate create');
    }
    for(const [,path,value] of writes)docs.set(path,value);
    return result;
  };
  const firestore={
    collection:name=>({doc:id=>({path:`${name}/${id}`})}),
    runTransaction:async callback=>{
      if(retryOnce){retryOnce=false;await run(callback,false);}
      return run(callback,true);
    }
  };
  return {firestore,docs,nativeGets,nativeWrites,get callbacks(){return callbacks;}};
}

test('production-shaped binding maps exact reads and atomic invitation/audit pair',async()=>{
  const f=fakeFirestore();
  const store=createNewStaffMfaCompletionFirestoreStore({firestore:f.firestore});
  const result=await store.runTransaction(async tx=>{
    assert.deepEqual(await tx.get(invitation),stored);
    assert.equal(await tx.get(`staffSetupProvenance/${B}`),null);
    assert.equal(await tx.get(`users/${target.uid}`),null);
    assert.equal(await tx.get(`users/${issuer.uid}`),null);
    assert.equal(await tx.get(audit),null);
    tx.update(invitation,stored);
    tx.create(audit,{eventId:`${A}_3`,invitationId:A});
    return 'confirmed';
  });
  assert.equal(result,'confirmed');
  assert.equal(f.docs.get(invitation).status,'issued');
  assert.equal(f.docs.get(audit).eventId,`${A}_3`);
  assert.equal(await store.runTransaction(async tx=>{
    assert.equal((await tx.get(invitation)).status,'issued');
    assert.equal((await tx.get(audit)).eventId,`${A}_3`);
    return 'observed';
  }),'observed');
  assert.equal(f.callbacks,2);
});

test('invalid and cross-invitation paths deny before native mutation',async()=>{
  for(const path of ['other/x',`staffSetupInvitations/${A}/nested`,`staffSetupAudit/${A}_4`,
    'users/a/b','users/../admin',`staffSetupProvenance/${A.toUpperCase()}`,
    `staffSetupProvenance/${C}`,'users/unrelated-user']){
    const f=fakeFirestore();
    const store=createNewStaffMfaCompletionFirestoreStore({firestore:f.firestore});
    await assert.rejects(store.runTransaction(async tx=>{
      await tx.get(invitation);await tx.get(path);
    }),denied,path);
    assert.equal(f.docs.size,1);
    assert.deepEqual(f.nativeGets,[invitation]);
    assert.deepEqual(f.nativeWrites,[]);
  }
  const f=fakeFirestore(),store=createNewStaffMfaCompletionFirestoreStore({firestore:f.firestore});
  await assert.rejects(store.runTransaction(tx=>tx.get(`staffSetupAudit/${A}_3`)),denied);
  await assert.rejects(store.runTransaction(async tx=>{
    await tx.get(invitation);await tx.get(`staffSetupAudit/${B}_3`);
  }),denied);
  await assert.rejects(store.runTransaction(async tx=>{
    await tx.get(invitation);await tx.get(`staffSetupInvitations/${B}`);
  }),denied);
  assert.deepEqual(f.nativeWrites,[]);
});

test('missing or corrupt invitation cannot seed dependent path authority',async()=>{
  for(const change of [docs=>docs.delete(invitation),
    docs=>docs.set(invitation,{...stored,provenanceId:C}),
    docs=>docs.set(invitation,{...stored,invitationId:C}),
    docs=>docs.set(invitation,{...stored,targetUid:'wrong-staff'})]){
    const f=fakeFirestore();change(f.docs);
    const store=createNewStaffMfaCompletionFirestoreStore({firestore:f.firestore});
    await assert.rejects(store.runTransaction(async tx=>{
      await tx.get(invitation);await tx.get(`staffSetupProvenance/${B}`);
    }),denied);
    assert.deepEqual(f.nativeGets,[invitation]);
    assert.deepEqual(f.nativeWrites,[]);
  }
});

test('write order, read-before-write, immutability and partial write fail closed',async()=>{
  for(const attempt of [
    async tx=>{await tx.get(invitation);tx.update(invitation,stored);},
    async tx=>{await tx.get(invitation);tx.create(audit,{eventId:`${A}_3`});},
    async tx=>{await tx.get(invitation);tx.update('users/admin-demo',{x:1});},
    async tx=>{await tx.get(invitation);await tx.get(audit);tx.update(audit,{x:1});},
    async tx=>{await tx.get(invitation);tx.update(invitation,stored);
      await tx.get(audit);},
    async tx=>{await tx.get(invitation);await tx.get(audit);
      tx.update(invitation,stored);tx.create(`staffSetupAudit/${B}_3`,{x:1});}
  ]){
    const f=fakeFirestore(),store=createNewStaffMfaCompletionFirestoreStore({firestore:f.firestore});
    await assert.rejects(store.runTransaction(attempt),denied);
    assert.deepEqual(f.docs.get(invitation),stored);
    assert.equal(f.docs.has(audit),false);
  }
});

test('cross-bound canonical invitation and audit payloads deny before native writes',async()=>{
  const alternate=invite.issueInvitation({issuer,issuerCurrent,target,
    provenance:{...provenance,markerId:C},intendedRole:'office',
    idempotencyKey:'store_demo_123456',now:T}).nextRecord;
  assert.equal(alternate.invitationId,A);
  assert.notEqual(alternate.provenanceId,stored.provenanceId);
  for(const [attempt,expectedNativeWrites] of [
    [async tx=>{await tx.get(invitation);await tx.get(audit);tx.update(invitation,alternate);},[]],
    [async tx=>{await tx.get(invitation);await tx.get(audit);tx.update(invitation,stored);
      tx.create(audit,{invitationId:C,eventId:`${A}_3`});},[['update',invitation]]],
    [async tx=>{await tx.get(invitation);await tx.get(audit);tx.update(invitation,stored);
      tx.create(audit,{invitationId:A,eventId:`${C}_3`});},[['update',invitation]]]
  ]){
    const f=fakeFirestore(),store=createNewStaffMfaCompletionFirestoreStore({firestore:f.firestore});
    await assert.rejects(store.runTransaction(attempt),denied);
    assert.deepEqual(f.docs.get(invitation),stored);
    assert.equal(f.docs.has(audit),false);
    assert.deepEqual(f.nativeWrites,expectedNativeWrites);
  }
});

test('transaction callback retry discards first binding/write state',async()=>{
  const f=fakeFirestore({retryOnce:true});
  const store=createNewStaffMfaCompletionFirestoreStore({firestore:f.firestore});
  await store.runTransaction(async tx=>{
    await tx.get(invitation);await tx.get(`staffSetupProvenance/${B}`);
    await tx.get(audit);tx.update(invitation,stored);
    tx.create(audit,{invitationId:A,eventId:`${A}_3`});
  });
  assert.equal(f.callbacks,2);
  assert.equal(f.docs.get(audit).eventId,`${A}_3`);
});

test('binding is unimported by account-admin callable entrypoint',()=>{
  const source=fs.readFileSync(new URL('../functions-account-admin/index.js',import.meta.url),'utf8');
  assert.equal(source.includes('new-staff-mfa-completion-firestore-store'),false);
});
