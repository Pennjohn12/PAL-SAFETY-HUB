import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createSmsPreparedReservationStore}=require('../functions/sms-prepared-reservation.js');
const {createSmsTrustedPreparationAdapter}=require('../functions/sms-trusted-preparation-adapter.js');
const {normalizeUsPhone,renderSmsMessage}=require('../functions/sms-trusted-preparation-policy.js');
const clone=value=>value===undefined?undefined:structuredClone(value),denial={code:'permission-denied'};
class FakeFirestore{constructor(){this.docs=new Map();this.queue=Promise.resolve();this.writes=0;}
  collection(name){return {doc:id=>({path:`${name}/${id}`})};}put(path,value){this.docs.set(path,clone(value));}
  value(path){return clone(this.docs.get(path)??null);}runTransaction(callback){const run=this.queue.then(async()=>{
    const work=new Map([...this.docs].map(([k,v])=>[k,clone(v)])),writes=[];
    const tx={get:async ref=>{const value=work.get(ref.path);return {exists:value!==undefined,data:()=>clone(value)};},
      create:(ref,value)=>{if(work.has(ref.path))throw Error('collision');work.set(ref.path,clone(value));writes.push(ref.path);},
      update:(ref,patch)=>{if(!work.has(ref.path))throw Error('missing');work.set(ref.path,{...work.get(ref.path),...clone(patch)});writes.push(ref.path);}};
    const result=await callback(tx);this.docs=work;this.writes+=writes.length;return result;});this.queue=run.catch(()=>{});return run;}}
const accessToken='A'.repeat(43);
const client={requestId:'0123456789abcdef0123456789abcdef',feature:'new-hire-intake',intakeId:'intake_1',
  intakeUrl:`https://pal-safety-hub.web.app/?intake=intake_1&access=${accessToken}`};
const auth={uid:'office-1',token:{email:'office@palcorp.com',email_verified:true}};
const profile={role:'office',status:'active',accountState:'active',disabled:false};
const intake={intakeId:'intake_1',phone:'(212) 555-0123',employeeName:'New Employee',projectName:'PAL Project',
  status:'Pending',archived:false,packetSubmitted:false,
  publicAccess:{version:2,tokenHash:crypto.createHash('sha256').update(accessToken).digest('hex'),
    expiresAt:{seconds:1_900_000_000,nanoseconds:0},revokedAt:null}};
const config={providerAccountSid:'AC'+'1'.repeat(32),callbackBaseUrl:'https://api.example.com/status'};
function fixture(){const db=new FakeFirestore();db.put('integrationSettings/pal',{smsMonthlyLimit:5});
  const store=createSmsPreparedReservationStore({db,callbackPepper:Buffer.alloc(32,0x51),
    callbackTokenKeyId:'p9-sms-callback-v1',nowSeconds:()=>1_800_000_000,activationMode:'enabled'});
  const state={profile:clone(profile),intake:clone(intake),config:clone(config)};
  const adapter=createSmsTrustedPreparationAdapter({store,getUserProfile:async()=>state.profile,
    getIntake:async()=>state.intake,getProviderConfig:async()=>state.config,
    bootstrapAdminEmails:new Set(),now:()=>new Date('2026-09-30T12:00:00Z')});return {db,state,adapter};}

test('actual shared Office phone URL and template helpers compose through facade and atomic store',async()=>{
  const f=fixture(),result=await f.adapter.prepare(client,auth),row=f.db.value(`integrationSmsLogs/${result.logId}`);
  assert.equal(row.destinationLast4,normalizeUsPhone(intake.phone).slice(-4));
  assert.equal(Object.hasOwn(row,'to'),false);assert.equal(Object.hasOwn(row,'messageBody'),false);
  assert.equal(Object.hasOwn(row,'destinationHash'),false);
  assert.equal(Object.hasOwn(row,'intakeUrl'),false);
  assert.equal(JSON.stringify(row).includes(accessToken),false);
  assert.equal(row.payloadHash.length,64);
  assert.match(renderSmsMessage({feature:client.feature,intakeUrl:client.intakeUrl,
    employeeName:intake.employeeName,projectName:intake.projectName}).messageBody,new RegExp(accessToken));
  assert.equal(row.usageId,'pal-2026-09');assert.equal(f.db.value('usage/pal-2026-09').smsSent,1);
});

test('Firestore Timestamp clone shape remains valid when active intake access is verified',async()=>{
  const f=fixture();f.state.intake.publicAccess.expiresAt={_seconds:1_900_000_000,_nanoseconds:0};
  const result=await f.adapter.prepare({...client,requestId:'f'.repeat(32)},auth);
  assert.equal(result.decision,'CREATE_PREPARED');
});

test('configured staging host remains an allowed secure intake origin',async()=>{
  const f=fixture(),url=client.intakeUrl.replace('pal-safety-hub.web.app','pal-safety-hub-staging.web.app');
  const result=await f.adapter.prepare({...client,requestId:'e'.repeat(32),intakeUrl:url},auth);
  assert.equal(result.decision,'CREATE_PREPARED');
});

test('omitted or empty employee name remains valid for both exact shared templates without fabrication',async()=>{
  let requestNumber=0;
  for(const feature of ['new-hire-intake','orientation-only'])for(const omit of [true,false]){
    const f=fixture();if(omit)delete f.state.intake.employeeName;else f.state.intake.employeeName='';
    requestNumber++;const request={...client,requestId:String(requestNumber).repeat(32),feature};
    const result=await f.adapter.prepare(request,auth),row=f.db.value(`integrationSmsLogs/${result.logId}`);
    assert.equal(Object.hasOwn(row,'messageBody'),false);
    const message=renderSmsMessage({feature,intakeUrl:client.intakeUrl,employeeName:'',projectName:intake.projectName}).messageBody;
    assert.equal(message.includes('undefined'),false);assert.equal(message.includes('New Employee'),false);
    if(feature==='new-hire-intake')assert.match(message,/Services: Please complete/);
    else assert.match(message,/required safety orientation is ready/);
  }
});

test('fresh denied authority and invalid authoritative intake perform no writes',async()=>{
  for(const change of [f=>{f.state.profile={role:'employee',status:'active'};},
    f=>{f.state.profile={...profile,status:'pending'};},f=>{f.state.intake={...intake,phone:'111'};},
    f=>{f.state.intake={...intake,intakeId:'other_intake'};},
    f=>{f.state.intake={...intake,publicAccess:{...intake.publicAccess,revokedAt:{seconds:1}}};},
    f=>{f.state.intake={...intake,publicAccess:{...intake.publicAccess,expiresAt:{seconds:1,nanoseconds:0}}};},
    f=>{f.state.intake={...intake,publicAccess:{...intake.publicAccess,expiresAt:{seconds:1_900_000_000,nanoseconds:1_000_000_000}}};},
    f=>{f.state.intake={...intake,publicAccess:{...intake.publicAccess,tokenHash:'0'.repeat(64)}};},
    f=>{f.state.intake={...intake,status:'good   to work'};},
    f=>{f.state.intake={...intake,archived:true};},
    f=>{f.state.intake={...intake,packetSubmitted:true};}]){
    const f=fixture(),before=f.db.writes;change(f);await assert.rejects(f.adapter.prepare(client,auth),denial);
    assert.equal(f.db.writes,before);assert.equal([...f.db.docs.keys()].some(x=>x.startsWith('integrationSmsLogs/')),false);}
  const f=fixture();
  await assert.rejects(f.adapter.prepare({...client,intakeUrl:`https://evil.example/?intake=intake_1&access=${accessToken}`},auth),denial);
  for(const intakeUrl of [
    `https://office@pal.jobsiteresources.com/?intake=intake_1&access=${accessToken}`,
    `https://pal.jobsiteresources.com:8443/?intake=intake_1&access=${accessToken}`,
    `https://pal.jobsiteresources.com/?intake=intake_1&access=${accessToken}#unexpected`
  ])await assert.rejects(f.adapter.prepare({...client,intakeUrl,requestId:crypto.randomBytes(16).toString('hex')},auth),denial);
});

test('authority is reread for every replay and a newly disabled actor causes no writes',async()=>{
  const f=fixture();await f.adapter.prepare(client,auth);const before=f.db.writes;
  f.state.profile={...profile,disabled:true};
  await assert.rejects(f.adapter.prepare(client,auth),denial);
  assert.equal(f.db.writes,before);assert.equal(f.db.value('usage/pal-2026-09').smsSent,1);
});

test('authoritative content and provider drift on exact replay deny with no additional writes',async()=>{
  for(const change of [f=>{f.state.intake={...intake,projectName:'Changed Project'};},
    f=>{f.state.config={...config,providerAccountSid:'AC'+'2'.repeat(32)};}]){
    const f=fixture();await f.adapter.prepare(client,auth);const before=f.db.writes,count=f.db.value('usage/pal-2026-09').smsSent;
    change(f);await assert.rejects(f.adapter.prepare(client,auth),denial);
    assert.equal(f.db.writes,before);assert.equal(f.db.value('usage/pal-2026-09').smsSent,count);}
});

test('shared policy is used by the current sender while trusted adapter remains unwired',()=>{
  const index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  const adapter=fs.readFileSync(new URL('../functions/sms-trusted-preparation-adapter.js',import.meta.url),'utf8');
  assert.match(index,/require\('\.\/sms-trusted-preparation-policy'\)/);
  assert.match(index,/renderSmsMessage\(\{feature,intakeUrl:request\.data\?\.intakeUrl/);
  assert.equal(index.includes('sms-trusted-preparation-adapter'),false);
  for(const forbidden of ['firebase-admin','onCall','onRequest','fetch(','twilio.com'])assert.equal(adapter.includes(forbidden),false);
});
