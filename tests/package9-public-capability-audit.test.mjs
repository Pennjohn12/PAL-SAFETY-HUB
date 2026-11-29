import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createRequire} from 'node:module';

const require=createRequire(import.meta.url);
const {
  MAX_DAILY_ACCESS_SUBMISSIONS,
  dailyAccessSubmissionDecision,
  evaluateDailyAccessTransaction,
  isExactDailyAccessReplay,
  normalizeDailyAccessSubmission
}=require(
  '../functions/public-capability-policy.js');
const backend=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
const publicLinks=fs.readFileSync(new URL('../assets/js/security/public-links.js',import.meta.url),'utf8');
const firebaseClient=fs.readFileSync(new URL('../assets/js/config/pal-firebase.js',import.meta.url),'utf8');
const projects=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const rules=fs.readFileSync(new URL('../firestore.rules',import.meta.url),'utf8');
const hosting=JSON.parse(fs.readFileSync(new URL('../firebase.json',import.meta.url),'utf8'));
const {publicSafetySignedView,publicTicketSignedView}=await import('../assets/js/security/public-links.js');

function namedFunction(source,name,context={}){
  const start=source.indexOf(`function ${name}(`);assert.notEqual(start,-1,name);
  const open=source.indexOf('{',source.indexOf(')',start));let depth=0,end=-1;
  for(let index=open;index<source.length;index++){
    if(source[index]==='{')depth++;
    else if(source[index]==='}'&&--depth===0){end=index+1;break;}
  }
  assert.notEqual(end,-1,name);
  return vm.runInNewContext(`(${source.slice(start,end)})`,context);
}

test('public signature link generation is CSPRNG-only and fails closed without it',()=>{
  const secure=namedFunction(publicLinks,'generateSecureToken',{crypto:{getRandomValues:value=>value.fill(7)}});
  assert.equal(secure(),'07'.repeat(24));
  const unavailable=namedFunction(publicLinks,'generateSecureToken',{});
  assert.throws(()=>unavailable(),/Secure link generation is unavailable/);
  assert.doesNotMatch(publicLinks,/Math\.random|Date\.now\(\).*tok_/);
});

test('daily bearer submission validates an exact bounded payload',()=>{
  const valid={
    token:'ab'.repeat(24),requestSecret:'cd'.repeat(32),employeeName:'  Jane   Worker ',timeIn:'07:30',unionLocal:'Local 12',
    last4Ssn:'1234',signature:'Jane Worker',confirmedFormKeys:['toolbox','safety','payroll']
  };
  const normalized=normalizeDailyAccessSubmission(valid);
  assert.deepEqual(normalized,{
    ...valid,employeeName:'Jane Worker',confirmedFormKeys:['payroll','safety','toolbox']
  });
  for(const mutation of [
    null,[],{...valid,extra:'no'}, {...valid,token:'AB'.repeat(24)}, {...valid,token:'a'.repeat(47)},
    {...valid,employeeName:['Jane']}, {...valid,timeIn:'7:30'}, {...valid,last4Ssn:1234},
    {...valid,signature:'x'.repeat(121)}, {...valid,confirmedFormKeys:['safety','safety']},
    {...valid,confirmedFormKeys:['unknown']}, {...valid,confirmedFormKeys:[]}
  ]) assert.equal(normalizeDailyAccessSubmission(mutation),null);
});

test('daily bearer ceiling is bounded and only byte-equivalent normalized replay succeeds',async()=>{
  assert.equal(MAX_DAILY_ACCESS_SUBMISSIONS,150);
  assert.equal(dailyAccessSubmissionDecision({submissionCount:0}),'create');
  assert.equal(dailyAccessSubmissionDecision({submissionCount:149}),'create');
  assert.equal(dailyAccessSubmissionDecision({submissionCount:150}),'full');
  for(const value of [-1,1.5,'1',null,false,NaN,Infinity,{},[]])
    assert.equal(dailyAccessSubmissionDecision({submissionCount:value}),'invalid',String(value));
  const expected=normalizeDailyAccessSubmission({
    token:'ab'.repeat(24),requestSecret:'cd'.repeat(32),employeeName:'Jane Worker',timeIn:'07:30',unionLocal:'Local 12',
    last4Ssn:'1234',signature:'Jane Worker',confirmedFormKeys:['safety','payroll']
  });
  assert.equal(isExactDailyAccessReplay({...expected},expected),true);
  for(const changed of ['employeeName','timeIn','unionLocal','last4Ssn','signature'])
    assert.equal(isExactDailyAccessReplay({...expected,[changed]:`${expected[changed]}x`},expected),false,changed);
  assert.equal(isExactDailyAccessReplay({...expected,confirmedFormKeys:['payroll']},expected),false);
  const sessionRef={kind:'session'},submissionRef={kind:'submission'};
  const gate=async(session,existing)=>evaluateDailyAccessTransaction({sessionRef,submissionRef,submission:expected,
    nowMs:1_000,transaction:{get:async ref=>ref===sessionRef
      ? {exists:session!==null,data:()=>session||{}}
      : {exists:existing!==null,data:()=>existing||{}}}});
  const active={status:'Active',expiresAt:{toDate:()=>new Date(2_000)},forms:[{key:'safety'},{key:'payroll'}],submissionCount:0};
  assert.equal((await gate(active,null)).outcome,'create');
  assert.equal((await gate(active,{...expected})).outcome,'replay');
  assert.equal((await gate(active,{...expected,signature:'Changed'})).outcome,'conflict');
  assert.equal((await gate({...active,submissionCount:150},null)).outcome,'full');
  assert.equal((await gate({...active,status:'Closed'},null)).outcome,'closed');
  assert.equal((await gate({...active,expiresAt:{toDate:()=>new Date(999)}},null)).outcome,'expired');
  assert.equal((await gate({...active,forms:[{key:'safety'}]},null)).outcome,'confirmations');
  assert.equal((await gate(null,null)).outcome,'missing');
  assert.match(backend,/evaluateDailyAccessTransaction\(\{[\s\S]*transaction, sessionRef, submissionRef, submission, nowMs: Date\.now\(\)/);
  assert.match(backend,/gate\.outcome === 'replay'[\s\S]*gate\.outcome === 'conflict'[\s\S]*gate\.outcome === 'full'/);
});

test('daily bearer expiry rejects malformed and elapsed dates before receipt lookup',async()=>{
  const submission=normalizeDailyAccessSubmission({token:'ab'.repeat(24),requestSecret:'cd'.repeat(32),
    employeeName:'Synthetic Worker',timeIn:'07:30',unionLocal:'Local 12',last4Ssn:'0000',
    signature:'Synthetic Worker',confirmedFormKeys:['safety']});
  const sessionRef={},submissionRef={};
  for(const expiresAt of [null,{}, {toDate:42}, {toDate:()=>new Date(NaN)},
    {toDate:()=>new Date(999)}, {toDate:()=>new Date(1000)},
    {toDate:()=>({getTime:()=>Infinity})}, {toDate:()=>({getTime:()=>2000})},
    {toDate:()=>{throw Error('private provider detail');}},
    Object.defineProperty({},'toDate',{get(){throw Error('private getter detail');}})]){
    let reads=0;
    const result=await evaluateDailyAccessTransaction({sessionRef,submissionRef,submission,nowMs:1000,
      transaction:{get:async ref=>{reads++;assert.equal(ref,sessionRef);
        return {exists:true,data:()=>({status:'Active',expiresAt,forms:[{key:'safety'}],submissionCount:0})};}}});
    assert.deepEqual(result,{outcome:'expired'});assert.equal(reads,1);
  }
  let reads=0;
  const valid=await evaluateDailyAccessTransaction({sessionRef,submissionRef,submission,nowMs:1000,
    transaction:{get:async ref=>{reads++;return ref===sessionRef
      ?{exists:true,data:()=>({status:'Active',expiresAt:{toDate:()=>new Date(1001)},forms:[{key:'safety'}],submissionCount:0})}
      :{exists:false};}}});
  assert.equal(valid.outcome,'create');assert.equal(reads,2);
});

test('public ticket and safety bearer writes cannot replace immutable form snapshots',()=>{
  const ticketRule=rules.slice(rules.indexOf('match /publicTicketSignatures'),rules.indexOf('match /publicSafetySignatures'));
  const safetyRule=rules.slice(rules.indexOf('match /publicSafetySignatures'),rules.indexOf('match /dailyAccessSessions'));
  assert.doesNotMatch(ticketRule,/affectedKeys\(\)\.hasOnly\(\[[\s\S]*'ticket'/);
  assert.doesNotMatch(safetyRule,/affectedKeys\(\)\.hasOnly\(\[[\s\S]*'safetyData'/);
  for(const value of [
    'requiredPublicText(request.resource.data.contractorSignature, 200000)',
    "request.resource.data.contractorSignatureType in ['drawn', 'typed']",
    'requiredPublicText(request.resource.data.contractorSignedBy, 120)',
    'requiredPublicText(request.resource.data.signedBy, 120)',
    'requiredPublicText(request.resource.data.typedSignature, 120)'
  ]) assert.ok(rules.includes(value),value);
  assert.doesNotMatch(projects,/updateDoc\(requestRef, \{[\s\S]{0,100}status: 'Signed', safetyData/);
  assert.doesNotMatch(projects,/updateDoc\(requestRef, \{[\s\S]{0,100}status: 'Signed',[\s\S]{0,80}ticket: signedTicket/);
  assert.match(projects,/publicSafetySignedView\(request, request\.safetyData \|\| \{\}\)/);
  assert.match(projects,/publicTicketSignedView\(request, ticketSnapshot\)/);
  for(const id of ['public-ticket-signer-name','public-ticket-typed-signature',
    'public-safety-signer-name','public-safety-typed-signature'])
    assert.match(projects,new RegExp(`id="${id}"[^>]*maxlength="120"`),id);
});

test('signed ticket projection overlays only bounded signature fields and supports legacy rows',()=>{
  const base={ticketNo:'EW-7',description:'Immutable work',amount:125,contractorSignedBy:''};
  const request={status:'Signed',ticket:{...base,description:'Snapshot work'},contractorSignature:'data:image/png;base64,ok',
    contractorSignatureType:'drawn',contractorTypedSignature:'',contractorSignedBy:'Jane Worker',
    contractorCompany:'GC',contractorSignedAt:'2026-09-30T10:00:00.000Z'};
  const projected=publicTicketSignedView(request,base);
  assert.equal(projected.description,'Immutable work');
  assert.equal(projected.amount,125);
  assert.equal(projected.contractorSignedBy,'Jane Worker');
  assert.equal(projected.gcSignatureStatus,'Signed');
  assert.equal(base.contractorSignedBy,'');

  const legacy=publicTicketSignedView({status:'Signed',ticket:{...base,contractorSignature:'legacy-image',
    contractorSignedBy:'Legacy Signer',contractorSignedAt:'2026-09-29T10:00:00.000Z'}},base);
  assert.equal(legacy.contractorSignedBy,'Legacy Signer');
  assert.equal(legacy.description,'Immutable work');
  const malformed=publicTicketSignedView({...request,contractorSignedBy:'x'.repeat(121)},base);
  assert.equal(malformed.contractorSignedBy,'');
});

test('signed safety projection is idempotent and preserves immutable snapshot fields',()=>{
  const base={topic:'Fall protection',notes:'Immutable notes',signIns:[{row:1,printName:'Existing'}]};
  const request={id:'request-a',status:'Signed',signedBy:'Jane Worker',typedSignature:'Jane Worker',signedAt:'2026-09-30T10:00:00.000Z'};
  const first=publicSafetySignedView(request,base);
  assert.equal(first.topic,'Fall protection');
  assert.equal(first.notes,'Immutable notes');
  assert.equal(first.signIns.length,2);
  assert.equal(first.signIns[1].source,'crew-link');
  const second=publicSafetySignedView(request,first);
  assert.equal(second.signIns.length,2);
  const sameTimeDifferentRequest=publicSafetySignedView({...request,id:'request-b'},second);
  assert.equal(sameTimeDifferentRequest.signIns.length,3);
  assert.equal(sameTimeDifferentRequest.signIns[2].publicSafetySignatureId,'request-b');
  assert.equal(base.signIns.length,1);

  const legacyRow={row:2,printName:'Legacy',signature:'Legacy',signedAt:'2026-09-29T10:00:00.000Z',source:'crew-link'};
  const legacy=publicSafetySignedView({status:'Signed',safetyData:{...base,signIns:[...base.signIns,legacyRow]}},
    {...base,signIns:[...base.signIns,legacyRow]});
  assert.deepEqual(legacy.signIns,[...base.signIns,legacyRow]);
  assert.equal(publicSafetySignedView({...request,typedSignature:['bad']},base).signIns.length,1);
});

test('public bearer lifecycle remains one-way, expiring, and revoked-state fail closed',()=>{
  for(const section of [
    rules.slice(rules.indexOf('match /publicTicketSignatures'),rules.indexOf('match /publicSafetySignatures')),
    rules.slice(rules.indexOf('match /publicSafetySignatures'),rules.indexOf('match /dailyAccessSessions'))
  ]) {
    assert.match(section,/resource\.data\.status == 'Pending'/);
    assert.match(section,/request\.resource\.data\.status == 'Signed'/);
    assert.match(section,/resource\.data\.expiresAt is timestamp/);
    assert.match(section,/request\.time < resource\.data\.expiresAt/);
    assert.match(section,/resource\.data\.status in \['Pending', 'Signed'\]/);
    assert.doesNotMatch(section,/resource\.data\.status in \[[^\]]*'Revoked'/);
  }
});

test('public capability URLs send no referrer while reloadable URL behavior is preserved',()=>{
  assert.match(projects,/<meta name="referrer" content="no-referrer" \/>/);
  const referrerHeaders=hosting.hosting.headers.flatMap(entry=>entry.headers)
    .filter(header=>header.key==='Referrer-Policy');
  assert.ok(referrerHeaders.length >= 2);
  assert.ok(referrerHeaders.every(header=>header.value==='no-referrer'));
  assert.match(projects,/new URLSearchParams\(window\.location\.search\)/);
  assert.doesNotMatch(projects,/history\.replaceState\([^\n]*(ticketToken|safetyToken|crewAccess)/);
});

test('unused legacy intake finalizer is fail-closed and current client uses only V2',()=>{
  assert.doesNotMatch(firebaseClient,/finalizePublicIntakeUploadCallable/);
  assert.match(firebaseClient,/finalizePublicIntakeUploadV2Callable/);
  assert.doesNotMatch(projects,/finalizePublicIntakeUploadCallable/);
  assert.match(projects,/finalizePublicIntakeUploadV2Callable/);
  const legacy=backend.slice(backend.indexOf('exports.finalizePublicIntakeUpload ='),
    backend.indexOf("const intakeId = cleanText(request.data?.intakeId",backend.indexOf('exports.finalizePublicIntakeUpload =')));
  assert.match(legacy,/throw new HttpsError\('failed-precondition', 'This legacy upload route is disabled/);
  assert.doesNotMatch(legacy,/db\.|admin\.storage|request\.data/);
});

test('remaining public capability limitations stay explicit',()=>{
  const coverage=fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_9_SENSITIVE_ACCESS_COVERAGE.md',import.meta.url),'utf8');
  for(const value of ['URL query parameters','browser history','App Check',
    'operator-facing revocation workflow','emulator behavior on final bytes'])assert.ok(coverage.includes(value),value);
});
