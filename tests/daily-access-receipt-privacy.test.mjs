// Actual saved callable body + policy, with model Firestore/Functions ports.
// No SDK import, server initialization, emulator or cloud access.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
const require=createRequire(import.meta.url);
const {dailyAccessReceiptId,normalizeDailyAccessSubmission,evaluateDailyAccessTransaction}=require('../functions/public-capability-policy');
const backend=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
const html=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const input=()=>({token:'ab'.repeat(24),requestSecret:'cd'.repeat(32),employeeName:'Jane Worker',last4Ssn:'1234',
  signature:'Jane Worker',unionLocal:'Local 12',timeIn:'07:30',confirmedFormKeys:['safety']});
function fixture(count=0){
  const docs=new Map(),reads=[],writes=[];
  const ref=path=>({path,collection:name=>({doc:id=>ref(path+'/'+name+'/'+id)})});
  const sessionPath='dailyAccessSessions/'+input().token;
  docs.set(sessionPath,{status:'Active',expiresAt:{toDate:()=>new Date(Date.now()+100000)},
    forms:[{key:'safety',formId:'form-1',title:'Daily safety'}],projectId:'project-1',submissionCount:count});
  docs.set('projects/project-1/fieldForms/form-1',{documentData:{signIns:[]}});
  const db={collection:name=>({doc:id=>ref(name+'/'+id)}),runTransaction:async callback=>{
    const staged=[];
    await callback({get:async reference=>{reads.push(reference.path);return {exists:docs.has(reference.path),data:()=>docs.get(reference.path)};},
      create:(reference,value)=>{assert.ok(!docs.has(reference.path));staged.push(['create',reference.path,value]);},
      update:(reference,value)=>staged.push(['update',reference.path,value])});
    for(const [kind,path,value] of staged){writes.push({kind,path,value});const before=docs.get(path)||{};
      docs.set(path,{...before,...value,submissionCount:value.submissionCount?.increment?(before.submissionCount||0)+value.submissionCount.increment:value.submissionCount??before.submissionCount});}
  }};
  const exports={};class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const field={serverTimestamp:()=>({timestamp:true}),increment:n=>({increment:n})};
  const source=backend.slice(backend.indexOf('exports.submitDailyAccess ='),backend.indexOf('exports.updateDailyAccessSubmission ='));
  vm.runInNewContext(source,{exports,db,onCall:(_options,handler)=>handler,HttpsError,
    normalizeDailyAccessSubmission,evaluateDailyAccessTransaction,dailyAccessReceiptId,admin:{firestore:{FieldValue:field}}});
  return {docs,reads,writes,sessionPath,submit:request=>exports.submitDailyAccess({data:request})};
}
test('receipt IDs depend only on a full independent request secret and session, not personal guesses',()=>{
  const request=input(),id=dailyAccessReceiptId(request.token,request.requestSecret);
  assert.match(id,/^[a-f0-9]{64}$/);assert.notEqual(id,request.requestSecret);
  for(const changed of ['0000','1234','9999'])assert.equal(dailyAccessReceiptId(request.token,{...request,last4Ssn:changed}.requestSecret),id);
  assert.notEqual(dailyAccessReceiptId(request.token,'ef'.repeat(32)),id);
  assert.notEqual(dailyAccessReceiptId('ac'.repeat(24),request.requestSecret),id);
  for(const secret of [undefined,'1234','x'.repeat(64),'c'.repeat(63),'c'.repeat(64)+'\n',request.token]){
    assert.equal(normalizeDailyAccessSubmission({...request,requestSecret:secret}),null);
    assert.throws(()=>dailyAccessReceiptId(request.token,secret),/^Error: DAILY_ACCESS_REQUEST_INVALID$/);
  }
  const {requestSecret,...legacy}=request;assert.equal(normalizeDailyAccessSubmission(legacy),null);
  for(const patch of [{token:request.token+'\n'},{last4Ssn:request.last4Ssn+'\n'}])assert.equal(normalizeDailyAccessSubmission({...request,...patch}),null);
});
test('at capacity correct/incorrect last-four guesses and existing/absent old identity records produce the same denial',async()=>{
  const observed=[];
  for(const oldExists of [false,true])for(const guess of ['0000','1234','9999']){
    const f=fixture(150),request={...input(),last4Ssn:guess};
    const oldId=createHash('sha256').update(`${request.token}|jane worker|1234`).digest('hex').slice(0,16);
    const oldPath=f.sessionPath+'/submissions/'+oldId;
    if(oldExists)f.docs.set(oldPath,{...input(),signature:'An existing signature'});
    try{await f.submit(request);assert.fail('capacity must deny');}catch(error){observed.push({code:error.code,message:error.message});}
    assert.equal(f.writes.length,0);assert.equal(f.reads.includes(oldPath),false);
    assert.deepEqual(f.reads,[f.sessionPath,f.sessionPath+'/submissions/'+dailyAccessReceiptId(request.token,request.requestSecret)]);
  }
  assert.ok(observed.every(value=>value.code==='resource-exhausted'&&value.message===observed[0].message));
});
test('actual callable creates once, replays its own secret at full capacity, and never persists or returns the secret',async()=>{
  const f=fixture(149),request=input(),first=await f.submit(request),writeCount=f.writes.length;
  assert.equal(first.confirmation,dailyAccessReceiptId(request.token,request.requestSecret));assert.equal(first.status,'saved');
  assert.equal(f.docs.get(f.sessionPath).submissionCount,150);
  assert.deepEqual(await f.submit(request),first);assert.equal(f.writes.length,writeCount);
  const stored=f.docs.get(f.sessionPath+'/submissions/'+first.confirmation);
  assert.equal(Object.hasOwn(stored,'requestSecret'),false);assert.doesNotMatch(JSON.stringify(f.writes),new RegExp(request.requestSecret));
  assert.deepEqual(Object.keys(first).sort(),['confirmation','status']);
  await assert.rejects(f.submit({...request,signature:'Changed'}),e=>e.code==='already-exists'&&!e.message.includes('employee check-in identity'));
  await assert.rejects(f.submit({...request,requestSecret:'ef'.repeat(32)}),e=>e.code==='resource-exhausted');
});
test('actual daily callable maps corrupt expiry to fixed denial without receipt reads or writes',async()=>{
  for(const expiresAt of [{toDate:()=>new Date(NaN)}, {toDate:()=>{throw Error('private timestamp failure');}},
    {toDate:()=>({getTime:()=>Infinity})}]){
    const f=fixture();f.docs.get(f.sessionPath).expiresAt=expiresAt;
    await assert.rejects(f.submit(input()),error=>error.code==='deadline-exceeded'&&error.message==='This crew access link has expired.');
    assert.deepEqual(f.reads,[f.sessionPath]);assert.equal(f.writes.length,0);
  }
});

test('browser uses a page-memory CSPRNG secret for manual replay and no PII-based or legacy fallback ID exists',()=>{
  const source=html.slice(html.indexOf('async function submitDailyCrewAccess()'),html.indexOf('function switchMainTab('));
  assert.match(source,/if \(!dailyCrewRequestSecret\)[\s\S]*new Uint8Array\(32\)[\s\S]*crypto.getRandomValues\(bytes\)/);
  assert.match(source,/requestSecret:dailyCrewRequestSecret/);
  assert.doesNotMatch(source,/Math\.random|(?:localStorage|sessionStorage)\.|dailyCrewRequestSecret\s*=\s*null|last4Ssn.*createHash/);
  const handler=backend.slice(backend.indexOf('exports.submitDailyAccess ='),backend.indexOf('exports.updateDailyAccessSubmission ='));
  assert.match(handler,/const confirmation = dailyAccessReceiptId\(token,submission.requestSecret\)/);
  assert.doesNotMatch(handler,/employeeName.toLowerCase|\.slice\(0, 16\)|identity was already used/);
});
test('actual browser submission retains one secret across uncertain manual attempts and fails closed without CSPRNG',async()=>{
  const source=html.slice(html.indexOf('async function submitDailyCrewAccess()'),html.indexOf('function switchMainTab('));
  for(const available of [false,true]){
    const requests=[],toasts=[];let randomCalls=0;
    const fields={name:'Jane Worker','time-in':'07:30',union:'Local 12',last4:'1234',signature:'Jane Worker'};
    const c=vm.createContext({crypto:available?{getRandomValues:bytes=>{randomCalls++;bytes.fill(3);return bytes;}}:undefined,
      currentPublicDailyAccess:{},publicDailyAccessToken:input().token,toast:value=>toasts.push(value),
      console:{error:()=>assert.fail('raw error must not be logged')},
      document:{querySelectorAll:()=>[{checked:true,dataset:{formKey:'safety'}}],getElementById:id=>
        id==='crew-access-certify'?{checked:true}:id==='crew-access-submit-btn'?{}:{value:fields[id.replace('crew-access-','')]||''}},
      submitDailyAccessCallable:async request=>{requests.push(request);throw Error('private details');}});
    vm.runInContext('let dailyCrewRequestSecret=null;'+source,c);await c.submitDailyCrewAccess();
    fields.last4='5678';await c.submitDailyCrewAccess();
    assert.equal(randomCalls,available?1:0);assert.equal(requests.length,available?2:0);
    if(available){assert.equal(requests[0].requestSecret,'03'.repeat(32));assert.equal(requests[1].requestSecret,requests[0].requestSecret);}
    assert.ok(toasts.every(value=>!value.includes('private details')));
  }
});
