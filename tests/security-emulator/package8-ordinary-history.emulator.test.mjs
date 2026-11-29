// PREPARED, UNRUN. Actual Firestore SDK transactions, synthetic live-Auth port.
// No HTTP/JWT/Auth emulator/browser/rules authorization credit from this matrix.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {createRequire} from 'node:module';
import {requireOrdinaryDemoScope,ordinaryRuntimeFixture,cleanupOrdinaryFixture,ORDINARY_DEMO_PROJECT,ORDINARY_RUNTIME_TYPES} from './ordinary-history-runtime-fixture.mjs';
import {loadOrdinaryRuntimeTransport} from './ordinary-history-source-loader.mjs';
requireOrdinaryDemoScope(process.env); // BEFORE SDK resolution or application load.
const sha=body=>createHash('sha256').update(body).digest('hex');
const manifestBytes=fs.readFileSync(new URL('../../PAL_CONTROL/PACKAGE_8_10_ORDINARY_HISTORY_SOURCE_MANIFEST.json',import.meta.url));
assert.equal(sha(manifestBytes),'b856d799b94c1ef04df2c081786c583077d03dcc02c72e50f85cdf0acd2b3c73');
const manifest=JSON.parse(manifestBytes),sourceRoot='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-ordinary-history-sdk-r01';
const bundleBytes=fs.readFileSync(sourceRoot+'/offline.stdout');assert.ok(bundleBytes.length<1048576);
const bundle=JSON.parse(bundleBytes);assert.deepEqual(bundle.manifest,manifest);assert.equal(Object.keys(bundle.files).length,50);
for(const row of manifest.files){
  assert.equal(sha(bundle.files[row.path]),row.sha256);assert.equal(Buffer.byteLength(bundle.files[row.path]),row.bytes);
  if(row.source!=='generated-candidate-entry'){
    assert.match(row.source,/^(functions|functions-employee-link|assets\/js)\/[-A-Za-z0-9_.]+$/);
    assert.equal(sha(fs.readFileSync(new URL('../../'+row.source,import.meta.url))),row.sourceSha256);
  }
}
const mark=name=>console.log('P8_ORDINARY_RUNTIME_'+name);
mark('GUARD_PASS');
test('ordinary history enforces actual Firestore query membership cursor and privacy boundaries',{timeout:75000},async()=>{
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-script-policy-3139c79-r03/candidate',sdk=createRequire(root+'/package.json');
  for(const [spec,pin] of Object.entries({'firebase-admin/app':'8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b',
    'firebase-admin/firestore':'6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98',
    'firebase-functions/v2/https':'d04105582d3f850c4e4729c94963a4f832fd2f4826e689de0bf67e11a3c0a964'})){
    const resolved=fs.realpathSync(sdk.resolve(spec)),relative=path.relative(fs.realpathSync(root),resolved);
    assert.ok(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative));assert.equal(sha(fs.readFileSync(resolved)),pin);
  }
  const {initializeApp,deleteApp}=sdk('firebase-admin/app'),{getFirestore}=sdk('firebase-admin/firestore');
  const {onCall,HttpsError}=sdk('firebase-functions/v2/https');
  const {createCallable:create}=loadOrdinaryRuntimeTransport(bundle,manifest);
  const f=ordinaryRuntimeFixture('ordinary-'+randomBytes(16).toString('hex')),key=randomBytes(32);
  const app=initializeApp({projectId:ORDINARY_DEMO_PROJECT},'pal-p8-ordinary-runtime'),db=getFirestore(app);
  let began=false,now=1800000000,keyCalls=0,revoked=false;
  const auth=role=>({uid:f.uid(role),token:{email:f.uid(role)+'@example.invalid',email_verified:true,auth_time:now-10,iat:now-5,exp:now+100}});
  const authApi={getUser:async uid=>({uid,email:uid+'@example.invalid',emailVerified:true,disabled:false,
    tokensValidAfterTime:new Date((revoked?now:now-1000)*1000).toISOString()})};
  const options={onCall,HttpsError,db,authApi,now:()=>now,readActivationMode:()=> 'enabled',
    readProjectId:()=> 'pal-safety-hub-staging',readCursorKey:()=>{keyCalls++;return key;},cursorSecret:{name:'SYNTHETIC_ORDINARY_CURSOR_KEY'},
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
  const routes=create(options),list=(role,projectId=f.a,cursor=null,collection='fieldForms',scope='project')=>
    routes.listOrdinaryFieldHistoryV1.run({auth:auth(role),data:{scope,projectId,collection,cursor}});
  const get=(role,id='r00',projectId=f.a,collection='fieldForms')=>routes.getOrdinaryFieldRecordV1.run({auth:auth(role),data:{projectId,collection,id}});
  const denied=(promise,code='permission-denied')=>assert.rejects(promise,e=>e instanceof HttpsError&&e.code===code
    &&!e.message.includes('SYNTHETIC_PRIVATE'));
  const read=async p=>{const snapshot=await db.doc(p).get();return snapshot.exists?snapshot.data():null;};
  try{
    assert.ok((await db.getAll(...f.manifest.map(p=>db.doc(p)))).every(row=>!row.exists));began=true;
    const batch=db.batch();for(const [p,data] of f.rows)batch.create(db.doc(p),data);await batch.commit();mark('SEEDED');
    let touches=0;const trap=new Proxy({},{get(){touches++;throw Error('PRIVATE');}});
    const disabled=create({...options,db:trap,authApi:trap,readActivationMode:()=> 'disabled',readCursorKey:()=>{touches++;throw Error('PRIVATE');}});
    for(const route of Object.values(disabled)){
      await denied(route.run({auth:null}),'unauthenticated');const request={auth:auth('employee')};
      Object.defineProperty(request,'data',{enumerable:true,get(){touches++;throw Error('PRIVATE');}});
      await denied(route.run(request),'failed-precondition');
    }assert.equal(touches,0);mark('SDK_GUARDS_PASS');
    for(const role of ['employee','foreman','office','admin']){
      const page=await list(role);assert.equal(page.items.length,20);assert.equal((await get(role)).documentData.notes,'Synthetic ordinary fixture');
      assert.deepEqual([...new Set(page.items.map(row=>row.formKey))].sort(),[...ORDINARY_RUNTIME_TYPES].sort());
    }
    for(let i=0;i<12;i++)assert.equal((await get('employee','r'+String(i).padStart(2,'0'))).formKey,ORDINARY_RUNTIME_TYPES[i]);
    await denied(list('outsider'));await denied(get('outsider'));await denied(get('employee','ordinary',f.b));
    assert.equal((await get('outsider','ordinary',f.b)).projectId,f.b);mark('MEMBERSHIP_PASS');
    const first=await list('employee'),second=await list('employee',f.a,first.nextCursor);
    assert.deepEqual(second.items.map(row=>row.id),['r24']);assert.equal(second.nextCursor,null);
    assert.equal(Buffer.from(first.nextCursor,'base64url').length,1052);
    for(const cursor of [first.nextCursor.slice(0,-3)+'BAD','invalid'])await denied(list('employee',f.a,cursor));
    await denied(list('foreman',f.a,first.nextCursor));await denied(list('employee',f.b,first.nextCursor));
    await denied(list('employee',f.a,first.nextCursor,'reports'));mark('CURSOR_PASS');
    for(const id of ['r20','r21','r22','r23'])await denied(get('admin',id));
    const reports=await list('employee',f.a,null,'reports');assert.deepEqual(reports.items.map(row=>row.id),['ordinary']);
    assert.equal((await get('employee','ordinary',f.a,'reports')).documentData.summary,'Synthetic daily report');
    for(const id of ['incident','payroll'])await denied(get('admin',id,f.a,'reports'));
    assert.doesNotMatch(JSON.stringify([first,second,reports]),/SYNTHETIC_PRIVATE|documentData|fixtureOwner|example.invalid/);mark('PRIVACY_PASS');
    for(const role of ['office','admin']){
      const page=await list(role,null,null,'fieldForms','office');assert.equal(page.items.length,20);
      assert.deepEqual((await list(role,null,page.nextCursor,'fieldForms','office')).items.map(row=>row.projectId),[f.a,f.b]);
    }await denied(list('employee',null,null,'fieldForms','office'));mark('OFFICE_PASS');
    revoked=true;await denied(get('employee'));revoked=false;
    const changed={...f.rows.get('projects/'+f.a),memberUids:[]};await db.doc('projects/'+f.a).set(changed);f.rows.set('projects/'+f.a,changed);
    await denied(list('employee',f.a,first.nextCursor));assert.equal((await get('foreman')).id,'r00');
    const pending={...f.rows.get('users/'+f.uid('foreman')),accountState:'pending'};
    await db.doc('users/'+f.uid('foreman')).set(pending);f.rows.set('users/'+f.uid('foreman'),pending);await denied(get('foreman'));
    assert.ok(keyCalls>0);mark('FRESH_AUTH_PASS');mark('MATRIX_PASS');
  }catch{mark('PRIMARY_FAILURE');throw Error('P8_ORDINARY_RUNTIME_ASSERTION_FAILED');}
  finally{
    try{if(began){await cleanupOrdinaryFixture(f,read,p=>db.doc(p).delete());mark('FIXTURE_CLEANUP_PASS');}}
    finally{key.fill(0);try{await db.terminate();}finally{await deleteApp(app);}}
  }
  mark('CLOSED_PASS');
});
