import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
import {buildSensitiveSeparationCandidate} from '../tools/package6-sensitive-separation-candidate.mjs';
const require=createRequire(import.meta.url);
const {ordinaryCrewCheckin,isSensitiveOrdinaryRecord}=require('../functions/sensitive-ordinary-projection');
const {normalizeDailyAccessSubmission,dailyAccessReceiptId,evaluateDailyAccessTransaction}=require('../functions/public-capability-policy');
const candidate=buildSensitiveSeparationCandidate();
const raw=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
const publicBackend=fs.readFileSync(new URL('../functions-public-intake/index.js',import.meta.url),'utf8');
const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const section=(s,a,b)=>{const start=s.indexOf(a),end=s.indexOf(b,start+a.length);assert.ok(start>=0&&end>start);return s.slice(start,end);};
const payload={token:'a'.repeat(48),requestSecret:'b'.repeat(64),employeeName:'Synthetic Employee',timeIn:'07:30',unionLocal:'Local Test',last4Ssn:'0000',signature:'Synthetic Employee',confirmedFormKeys:['payroll','safety','toolbox']};

function submissionHarness({failCreate=0}={}){
  const docs=new Map(),writes=[];let staged=[],created=0;
  const ref=path=>({path,collection:name=>({doc:id=>ref(path+'/'+name+'/'+id)}),doc:id=>ref(path+'/'+id)});
  const confirmation=dailyAccessReceiptId(payload.token,payload.requestSecret),sessionPath='dailyAccessSessions/'+payload.token;
  const session={status:'Active',expiresAt:{toDate:()=>new Date(Date.now()+60000)},projectId:'project-test',projectName:'Synthetic',workDate:'2026-10-31',submissionCount:0,
    forms:[{key:'payroll',formId:'private-payroll'},{key:'safety',formId:'safety'},{key:'toolbox',formId:'toolbox'}]};
  docs.set(sessionPath,session);docs.set('sensitivePayrollForms/private-payroll',{documentData:{rows:[]}});
  docs.set('projects/project-test/fieldForms/safety',{documentData:{signIns:[]}});docs.set('projects/project-test/fieldForms/toolbox',{documentData:{rows:[]}});
  const db={collection:name=>({doc:id=>ref(name+'/'+id)}),runTransaction:async callback=>{
    staged=[];created=0;const result=await callback({get:async r=>({exists:docs.has(r.path),data:()=>docs.get(r.path)}),
      create:(r,row)=>{if(++created===failCreate)throw Error('synthetic storage failure');assert.ok(!docs.has(r.path));staged.push([r.path,row]);},
      update:(r,patch)=>{assert.ok(docs.has(r.path));staged.push([r.path,{...docs.get(r.path),...patch}]);}});
    for(const [p,r]of staged){docs.set(p,r);writes.push([p,r]);}return result;
  }};
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const c=vm.createContext({exports:{},onCall:(_,handler)=>handler,db,crypto,HttpsError,ordinaryCrewCheckin,isSensitiveOrdinaryRecord,normalizeDailyAccessSubmission,dailyAccessReceiptId,evaluateDailyAccessTransaction,
    cleanText:(v,n)=>String(v||'').slice(0,n),cleanTime:v=>/^\d{2}:\d{2}$/.test(v)?v:'',hoursBetween:()=>({regular:8,overtime:0,total:8}),
    assertDailyAccessProject:async()=>{},
    admin:{firestore:{FieldValue:{serverTimestamp:()=> 'SYNTHETIC_TIMESTAMP',increment:n=>n}}}});
  // The checkout handler reads the session before entering its transaction.
  db.collection=name=>({doc:id=>({...ref(name+'/'+id),get:async()=>({exists:docs.has(name+'/'+id),data:()=>docs.get(name+'/'+id)})})});
  vm.runInContext(section(candidate.backend,'exports.submitDailyAccess =','exports.closeDailyAccessSession ='),c);
  return {docs,writes,confirmation,sessionPath,submit:()=>c.exports.submitDailyAccess({data:payload}),
    checkout:()=>c.exports.updateDailyAccessSubmission({auth:{uid:'synthetic-foreman',token:{}},data:{token:payload.token,submissionId:confirmation,timeIn:'07:30',timeOut:'15:30'}})};
}

test('actual candidate crew submission keeps SSN only in private vault and payroll while ordinary safety toolbox and crew receipts exclude it',async()=>{
  const f=submissionHarness();assert.equal((await f.submit()).status,'saved');
  const privateRows=[...f.docs].filter(([p])=>p.startsWith('sensitive'));
  assert.equal(privateRows.length,2);assert.ok(privateRows.some(([,r])=>r.last4Ssn==='0000'));
  const ordinary=[...f.docs].filter(([p])=>!p.startsWith('sensitive'));
  for(const [,r]of ordinary)assert.doesNotMatch(JSON.stringify(r),/last4Ssn|ssnLast4|0000/);
  const crew=f.docs.get(f.sessionPath+'/submissions/'+f.confirmation);assert.equal(crew.employeeName,payload.employeeName);
  assert.equal(f.docs.get('projects/project-test/fieldForms/safety').documentData.signIns.length,1);
  assert.equal(f.docs.get('projects/project-test/fieldForms/toolbox').documentData.rows.length,1);
  assert.equal(f.docs.get('sensitivePayrollForms/private-payroll').documentData.rows[0].ssnLast4,'0000');
});

test('private receipt controls exact replay with no second ordinary or protected write and rejects changed sensitive input',async()=>{
  const f=submissionHarness();await f.submit();const count=f.writes.length;
  await f.submit();assert.equal(f.writes.length,count);
  const protectedRow=[...f.docs].find(([p])=>p.startsWith('sensitiveDailyAccessVaults/'));
  protectedRow[1].last4Ssn='9999';await assert.rejects(f.submit(),{code:'already-exists'});assert.equal(f.writes.length,count);
});

test('private and ordinary receipt creation fail atomically without partial disclosure or fallback',async()=>{
  for(const failCreate of [1,2]){
    const f=submissionHarness({failCreate}),before=structuredClone([...f.docs].map(([p,r])=>[p,{...r,expiresAt:undefined}])) ;
    await assert.rejects(f.submit());assert.equal(f.writes.length,0);
    assert.deepEqual([...f.docs].map(([p,r])=>[p,{...r,expiresAt:undefined}]),before);
    assert.equal([...f.docs.keys()].filter(p=>p.startsWith('sensitiveDailyAccessVaults/')).length,0);
  }
});

test('actual candidate checkout updates private payroll and projected attendance without resurrecting an ordinary payroll row',async()=>{
  const f=submissionHarness();await f.submit();await f.checkout();
  const ordinary=f.docs.get(f.sessionPath+'/submissions/'+f.confirmation);assert.equal(ordinary.status,'Checked Out');assert.equal(ordinary.totalHours,'8.00');
  assert.doesNotMatch(JSON.stringify(ordinary),/last4Ssn|ssnLast4/);
  const payroll=f.docs.get('sensitivePayrollForms/private-payroll');assert.equal(payroll.documentData.rows[0].ssnLast4,'0000');assert.equal(payroll.documentData.rows[0].totalHours,'8.00');
  assert.ok(![...f.docs.keys()].some(p=>p==='projects/project-test/fieldForms/private-payroll'));
});

test('sensitive contamination in an ordinary safety row refuses crew writes without scrubbing or migrating the source',async()=>{
  const f=submissionHarness(),row=f.docs.get('projects/project-test/fieldForms/safety');row.documentData.rows=[{ssn:'000-00-0000'}];
  await assert.rejects(f.submit(),{code:'permission-denied'});assert.equal(f.writes.length,0);assert.equal(row.documentData.rows[0].ssn,'000-00-0000');
});

test('ordinary receipt allowlist cannot copy extra SSN banking or identity metadata and does not invoke getters',()=>{
  const row={};for(const k of ['confirmation','employeeName','timeIn','timeOut','unionLocal','signature','confirmedFormKeys','projectId','projectName','workDate','submittedAt','submittedAtText','status','totalHours','regularHours','overtimeHours'])row[k]='synthetic';
  for(const k of ['last4Ssn','ssn','bankAccount','routingNumber','payrollIdFiles'])Object.defineProperty(row,k,{enumerable:true,get(){throw Error('must not read');}});
  assert.equal(Object.keys(ordinaryCrewCheckin(row)).length,16);
  Object.defineProperty(row,'employeeName',{enumerable:true,get(){throw Error('private getter');}});
  assert.throws(()=>ordinaryCrewCheckin(row),{message:'ORDINARY_CREW_PROJECTION_DENIED'});
});

test('candidate isolates payroll creation update and receipts without editing frozen backend or adopting rules',()=>{
  new vm.Script(candidate.backend);
  assert.ok(candidate.backend.includes("db.collection('sensitivePayrollForms').where('projectId'"));
  assert.ok(candidate.backend.includes("payrollRef = db.collection('sensitivePayrollForms').doc(payroll.formId)"));
  assert.ok(!candidate.backend.includes("const payrollRef = await db.collection('projects').doc(access.project.id).collection('fieldForms').add({"));
  assert.ok(raw.includes("const submissionRef = sessionRef.collection('submissions').doc(confirmation);"));
  assert.equal(candidate.state,'LOCAL_UNADOPTED_SOURCE_NO_SDK_RULES_COMPILER_OR_DEPLOYMENT_CREDIT');
});

test('candidate rules deny protected stores and sensitive legacy records without an Office bypass and close old identity object folder',()=>{
  for(const name of ['sensitiveDailyAccessVaults','sensitivePayrollForms'])assert.match(candidate.rules,new RegExp('match /'+name+'/\\{recordId\\} \\{\\n      allow read, write, delete: if false;'));
  for(const name of ['reports/{reportId}','fieldForms/{formId}'])
    assert.ok(candidate.rules.includes('match /'+name+' {\n        allow read, write, delete: if false;'));
  const intake=section(candidate.rules,'    match /newHireIntakes/','    match /sensitiveDailyAccessVaults/');
  assert.ok(intake.includes('allow get, list: if isOffice() && !p6SensitiveFields(resource.data)'));
  assert.ok(intake.includes('!p6SensitiveFields(request.resource.data)'));
  assert.ok(candidate.rules.includes('allow read: if !p6SensitiveFields(resource.data) && activeProfile()'));
  const storage=section(candidate.storage,'    match /newHireIntakes/','    match /quarantine/');
  assert.ok(storage.includes("allow read: if folder == 'certUploads' && isOffice()"));
  assert.ok(storage.includes("allow write: if folder == 'certUploads' && isOffice()"));
});

test('actual payroll-upload mutation stores notes only in vault and emits ordinary completion markers',()=>{
  const body=section(publicBackend,'    const update = { status: \'Ready for Review\', updatedAt: FieldValue.serverTimestamp() };','    transaction.update(authorizationRef,');
  const updates=[],vault=[];
  vm.runInNewContext(body,{grant:{folder:'payrollIdUploads'},notes:'Synthetic SSN 000-00-0000 bank notes',files:[{type:'Social Security Card'}],totalCount:1,
    sensitiveRef:'vault',intakeRef:'ordinary',FieldValue:{serverTimestamp:()=> 'SYNTHETIC'},transaction:{set:(p,r)=>vault.push([p,r]),update:(p,r)=>updates.push([p,r])}});
  assert.equal(vault[0][1].payrollIdNotes,'Synthetic SSN 000-00-0000 bank notes');
  assert.doesNotMatch(JSON.stringify(updates),/000-00-0000|payrollIdNotes|payrollIdFiles/);
  assert.equal(updates[0][1].payrollIdUploadsCompleted,true);
});

test('signed-in W4 path cannot write full SSN to ordinary intake and leaves entered form open on refusal',()=>{
  const fn=section(page,'  async function saveNewHireW4Form()','  function normalizedEmployeePhone');
  assert.doesNotMatch(fn,/setDoc\(|updateDoc\(/);
  assert.ok(fn.includes("if (publicNewHireIntakeId) await savePublicIntakeAction('w4', w4Form)"));
  assert.ok(fn.includes("else throw new Error('Use the protected employee intake link"));
  assert.ok(fn.includes('your entered form remains open'));
});

test('actual signed-in W4 save refuses direct persistence preserves inputs and restores controls',async()=>{
  const source=section(page,'  async function saveNewHireW4Form()','  function normalizedEmployeePhone');
  const controls=new Map(),messages=[];let writes=0,closed=0,publicCalls=0;
  const input=id=>{if(!controls.has(id))controls.set(id,{value:id==='nh-w4-ssn'?'000-00-0000':'Synthetic',disabled:false,textContent:'Save W-4 Form'});return controls.get(id);};
  const c=vm.createContext({requireCloudConnection:()=>true,currentUser:{uid:'synthetic-office'},publicNewHireIntakeId:null,currentNewHireW4Id:'synthetic-intake',
    document:{getElementById:input},toast:message=>messages.push(message),console:{error:()=>{}},closeModal:()=>closed++,
    setDoc:()=>writes++,updateDoc:()=>writes++,savePublicIntakeAction:()=>publicCalls++});
  vm.runInContext(source+'\nglobalThis.save=saveNewHireW4Form;',c);await c.save();
  assert.equal(writes,0);assert.equal(publicCalls,0);assert.equal(closed,0);assert.equal(input('nh-w4-ssn').value,'000-00-0000');
  assert.equal(input('save-newhire-w4-btn').disabled,false);assert.ok(messages.at(-1).includes('your entered form remains open'));
});

test('server ordinary reader fences reject nested sensitive keys and aliases without blocking inspection safety discussion',()=>{
  for(const key of ['SSN','ssn_4','last4Ssn','social_security_number','bank_account_number','routingNumber','salary','pay_rate','netPay'])
    assert.equal(isSensitiveOrdinaryRecord({formKey:'harness-checklist',documentData:{rows:[{[key]:'synthetic'}]}}),true,key);
  for(const formKey of ['Daily Payroll','W-4','weekly-payroll','Social Security Card','Driver License / Photo ID'])
    assert.equal(isSensitiveOrdinaryRecord({formKey,documentData:{}}),true,formKey);
  for(const formKey of ['harness-checklist','daily-safety-meeting','weekly-toolbox-talk','jha-fireproofing'])
    assert.equal(isSensitiveOrdinaryRecord({formKey,documentData:{notes:'Discuss payroll privacy and identity protection',rows:[]}}),false,formKey);
  let touched=false;const bad={};Object.defineProperty(bad,'ssn',{enumerable:true,get(){touched=true;throw Error('private');}});
  assert.equal(isSensitiveOrdinaryRecord({documentData:bad}),true);assert.equal(touched,false);
  const cycle={};cycle.self=cycle;assert.equal(isSensitiveOrdinaryRecord({documentData:cycle}),true);
  assert.equal(isSensitiveOrdinaryRecord({documentData:{x:Date}}),true);
  assert.ok(candidate.ordinaryHistory.includes('!canUseLegacyFieldForm({...row,id})||isSensitiveOrdinaryRecord(row)'));
  assert.equal(candidate.backend.split('|| isSensitiveOrdinaryRecord(row)').length,3);
});

test('candidate retains current active-account rules rather than importing older candidate authority',()=>{
  const current=fs.readFileSync(new URL('../firestore.rules',import.meta.url),'utf8').replaceAll('\r\n','\n');
  const currentAuth=section(current,'    function activeProfile()','    function isBootstrapAdmin()');
  assert.ok(candidate.rules.includes(currentAuth));
  assert.ok(candidate.rules.includes("(!('status' in profile()) || profile().status == 'active')"));
  assert.ok(candidate.rules.includes("match /employees/{employeeId} {\n      allow read: if isOffice() && !p6SensitiveFields(resource.data)"));
});
