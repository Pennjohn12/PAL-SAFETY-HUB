import fullStaging from '../functions/employee-certification-full-staging-draft.js';
import {createHash} from 'node:crypto';
import hostCandidate from '../functions/employee-certification-host-candidate.js';
import sessionService from '../functions/linked-field-session-service.js';
import officeActor from '../functions-public-intake/sensitive-vault-actor-candidate.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import ownerSnapshots from '../functions/linked-field-snapshot-providers.js';
import repository from '../functions/employee-certification-repository.js';
import candidate from '../functions/employee-certification-upload-candidate.js';

const { snapshotLinkedFieldAuth, snapshotLinkedFieldEmployee } = ownerSnapshots;
const { createEmployeeCertificationRepository } = repository;
const now = '2026-11-20T12:00:00.000Z';
const input = Object.freeze({type:'OSHA 10', title:'OSHA 10', issueDate:'2026-11-01',
  expirationDate:'2027-11-01', fileName:'certificate.pdf', contentType:'application/pdf', size:100});
const sub = id => 'employeeCertificationSubmissions/'+id;
const audit = id => 'employeeCertificationAudit/'+id;
const scan = id => 'employeeCertificationScanEvidence/'+id;
const old = Object.freeze({type:'OSHA 10', title:'OSHA 10', expirationDate:'2025-11-01'});

function setup(clock = ()=>now) {
  const rows = new Map(), auth = new Map(), commits = [];
  function seed(uid, id) {
    const email = uid+'@example.invalid';
    const account = { uid, email, emailVerified:true, disabled:false };
    const employee = { id, emailCanonical:email, certifications:[old] };
    const claim = { employeeId:id, authUid:uid, creatorUid:'creator', approvingUid:'approver',
      state:'active', version:1, lockVersion:1 };
    auth.set(uid, account);
    rows.set('users/'+uid, { uid, email, accountState:'active', disabled:false });
    rows.set('employees/'+id, employee);
    rows.set('employeeIdentityClaims/'+id, claim);
    rows.set('employeeIdentityLinks/'+uid, {...claim, authEmailCanonical:email, intakeId:'',
      authSnapshotHash:snapshotLinkedFieldAuth(account), employeeSnapshotHash:snapshotLinkedFieldEmployee(employee)});
  }
  seed('owner', 'employee');
  seed('other', 'another');
  rows.set('users/reviewer', { uid:'reviewer', role:'office' });
  const doc = path => ({ path });
  const query = (path, clauses = [], cap) => ({
    query:true, path, clauses, cap, doc:id=>doc(path+'/'+id),
    where(field, op, value) {
      assert.equal(op, '=='); return query(path, [...clauses,[field,value]], cap);
    },
    limit:limit=>query(path,clauses,limit)
  });
  const db = { doc, collection:query, async runTransaction(callback) {
    const writes = [];
    const transaction = {
      async get(ref) {
        assert.equal(writes.length, 0, 'transactions read before writes');
        if (ref.query) {
          assert.ok([2,12,13,51].includes(ref.cap), 'bounded reads');
          const matches=[...rows].filter(([key,value])=>key.split('/')[0]===ref.path
            && ref.clauses.every(([field, expected])=>value[field]===expected)).slice(0,ref.cap);
          return {size:matches.length,docs:matches.map(([key,value])=>({id:key.split('/')[1],ref:{path:key},data:()=>structuredClone(value)}))};
        }
        return { exists:rows.has(ref.path), data:()=>structuredClone(rows.get(ref.path)) };
      },
      create:(ref,value)=>writes.push(['create',ref.path,value]),
      update:(ref,value)=>writes.push(['update',ref.path,value]),
      delete:()=>assert.fail('deletion must never be used'),
      set:()=>assert.fail('generic replacement must never be used')
    };
    const result = await callback(transaction);
    const next = new Map(rows);
    for (const [op,path,value] of writes) {
      assert.equal(next.has(path), op==='update', 'must create absent and update present records');
      next.set(path, structuredClone(op==='update' ? {...next.get(path),...value} : value));
    }
    for (const [path,value] of next) rows.set(path,value);
    if (writes.length) commits.push(writes);
    return result;
  } };
  const workflow = createEmployeeCertificationRepository({
    db, authApi:{getUser:async uid=>structuredClone(auth.get(uid))}, now:clock,
    authorizeOffice:async (tx, requestAuth)=>{
      if (requestAuth?.uid !== 'reviewer') return {allowed:false};
      const profile = (await tx.get(doc('users/reviewer'))).data();
      return {uid:profile.uid, allowed:profile.role==='office', verifiedActive:true};
    }
  });
  const calls = [];
  const authApi = {getUser:async uid=>structuredClone(auth.get(uid))};
  const upload = candidate.createEmployeeCertificationUploadCandidate({db, authApi, now:clock,
    async inspectExactObject(descriptor) {
      calls.push(descriptor);
      if (fixture.afterInspect) await fixture.afterInspect();
      return {...descriptor, createdAt:now, sha256:'a'.repeat(64), signatureVerified:true, ...fixture.inspectionReceipt};
    },
    async verifyScannerReport(request) {
      if (request !== fixture.verifiedRequest) throw new Error('unverified');
      return structuredClone(fixture.report);
    }
  });
  async function claim(id = 'renewal') {
    await workflow.createPending('owner', id, input);
    await workflow.reserveUpload('owner', id, 'auth-'+id);
    return upload.claimGrant('owner', id, 'auth-'+id);
  }
  async function finalize(id = 'renewal') {
    await claim(id);
    return upload.finalize('owner', id, 'auth-'+id, '1');
  }
  async function ready(id = 'renewal', result = 'clean') {
    await finalize(id);
    const job = rows.get('employeeCertificationScanJobs/'+id);
    fixture.verifiedRequest = Object.freeze({});
    fixture.report = {...job, result, verifiedUntil:'2026-11-20T12:05:00.000Z'};
    await upload.recordScan(fixture.verifiedRequest);
  }
  const fixture = {rows,auth,workflow,commits,upload,calls,claim,finalize,ready,db,authApi};
  return fixture;
}

const authorization = id => 'employeeCertificationUploadAuthorizations/'+id;
test('reserve atomically binds one short-lived metadata authorization and closes pre-upload cancellation', async ()=>{
  const {rows, workflow, commits} = setup();
  await workflow.createPending('owner','renewal',input);
  const result = await workflow.reserveUpload('owner','renewal','server-issued-id');
  assert.deepEqual(result, {version:1, authorizationId:'server-issued-id', submissionId:'renewal',
    ownerUid:'owner', employeeId:'employee', linkVersion:1, lockVersion:1,
    objectPath:'quarantine/employeeCertifications/employee/renewal.pdf', contentType:'application/pdf',
    size:100, reservedAt:now, expiresAt:'2026-11-20T12:15:00.000Z', state:'reserved'});
  assert.deepEqual(rows.get(authorization('server-issued-id')),result);
  assert.equal(rows.get(sub('renewal')).uploadState,'reserved');
  assert.equal(rows.get(sub('renewal')).uploadAuthorizationId,'server-issued-id');
  assert.equal(rows.get(sub('renewal')).reviewStatus,'pending');
  assert.deepEqual(commits[1].map(([op,path])=>[op,path]),
    [['create',authorization('server-issued-id')],['update',sub('renewal')]]);
  await assert.rejects(workflow.cancelAwaitingUpload('owner','renewal'),/DENIED/);
  await assert.rejects(workflow.reserveUpload('owner','renewal','another-id'),/DENIED/);
  await workflow.createPending('owner','another-submission',input);
  await assert.rejects(workflow.reserveUpload('owner','another-submission','server-issued-id'),/DENIED/);
  assert.equal(commits.length,3);
  assert.equal(rows.get(sub('another-submission')).uploadState,'awaiting-upload');
});

test('reserve rejects foreign, cancelled, revoked, collision, malformed identity and invalid time before writes', async ()=>{
  for (const [uid, mutate, time] of [
    ['other',()=>{}],
    ['owner',({rows})=>{Object.assign(rows.get(sub('renewal')),{reviewStatus:'cancelled',uploadState:'cancelled'});}],
    ['owner',({rows})=>{rows.get(sub('renewal')).cancelledAt=now;}],
    ['owner',({rows})=>{rows.get(sub('renewal')).linkVersion=2;}],
    ['owner',({rows})=>{rows.get('employeeIdentityLinks/owner').state='revoked';}],
    ['owner',({rows})=>{rows.set(authorization('grant'),{state:'expired'});}],
    ['owner',({rows})=>{rows.get(sub('renewal')).reservedObjectPath='quarantine/employeeCertifications/another/renewal.pdf';}],
    ['owner',({rows})=>{rows.get(sub('renewal')).contentType='image/png';}],
    ['owner',({rows})=>{rows.get(sub('renewal')).size=0;}],
    ['owner',()=>{},'invalid'],
    ['owner',()=>{},'9999-12-31T23:59:59.999Z']
  ]) {
    let clock = now;
    const fixture = setup(()=>clock);
    await fixture.workflow.createPending('owner','renewal',input);
    mutate(fixture); if (time) clock = time;
    await assert.rejects(fixture.workflow.reserveUpload(uid,'renewal','grant'));
    assert.equal(fixture.commits.length,1);
  }
});

test('composition binds pending metadata to the authenticated employee and rejects request target overrides', async ()=>{
  const {rows,workflow,commits} = setup();
  await assert.rejects(workflow.createPending('owner','foreign',{...input,employeeId:'another'}), /Unsupported/);
  assert.equal(commits.length,0);
  assert.deepEqual(await workflow.createPending('owner','renewal',input),
    {submissionId:'renewal',reviewStatus:'pending',uploadState:'awaiting-upload'});
  assert.equal(rows.get(sub('renewal')).ownerUid,'owner');
  assert.equal(rows.get(sub('renewal')).employeeId,'employee');
  assert.deepEqual(rows.get('employees/employee').certifications,[old]);
  assert.deepEqual(commits[0].map(([op,path])=>[op,path]),[['create',sub('renewal')]]);
  await assert.rejects(workflow.createPending('owner','renewal',input));
  assert.equal(commits.length,1);
});

test('pending quota is per employee and owner cancellation frees a slot without deletion', async ()=>{
  const {rows,workflow,commits} = setup();
  for(let i=0;i<12;i++) await workflow.createPending('owner','pending-'+i,input);
  await assert.rejects(workflow.createPending('owner','extra',input), /DENIED/);
  await workflow.createPending('other','other-renewal',input);
  await assert.rejects(workflow.cancelAwaitingUpload('other','pending-0'), /DENIED/);
  assert.equal(commits.length,13);
  await workflow.cancelAwaitingUpload('owner','pending-0');
  const cancelled = rows.get(sub('pending-0'));
  assert.equal(cancelled.reviewStatus,'cancelled');
  assert.equal(cancelled.cancelledByUid,'owner');
  assert.equal(cancelled.fileName,input.fileName);
  await workflow.createPending('owner','extra',input);
  assert.equal(rows.get(sub('extra')).reviewStatus,'pending');
});

test('issued upload or finalized record cannot be withdrawn via awaiting-upload cancellation', async ()=>{
  for (const patch of [{uploadAuthorizationId:'grant'},{objectIdentity:{}},{uploadState:'finalized'}]) {
    const {rows,workflow,commits} = setup();
    await workflow.createPending('owner','renewal',input);
    Object.assign(rows.get(sub('renewal')),patch);
    await assert.rejects(workflow.cancelAwaitingUpload('owner','renewal'),/DENIED/);
    assert.equal(commits.length,1);
  }
});

test('approval performs a single atomic history append, submission transition and audit create', async ()=>{
  const {rows,workflow,commits,ready} = setup();
  await ready();
  await workflow.approve({uid:'reviewer'},'renewal');
  const approved = rows.get(sub('renewal'));
  assert.equal(approved.reviewStatus,'approved');
  assert.deepEqual(rows.get('employees/employee').certifications,[old,approved]);
  assert.deepEqual(rows.get('employees/another').certifications,[old]);
  assert.equal(rows.get(audit('renewal')).actorUid,'reviewer');
  assert.deepEqual(rows.get(audit('renewal')).objectIdentity,approved.objectIdentity);
  assert.deepEqual(commits.at(-1).map(([op,path])=>[op,path]),
    [['update','employees/employee'],['update',sub('renewal')],['create',audit('renewal')]]);
  await assert.rejects(workflow.approve({uid:'reviewer'},'renewal'));
  assert.equal(commits.length,6);
});

test('approval requires Office authority, exact trusted scan and finalized owned submission', async ()=>{
  for (const [uid,mutate] of [
    ['other',()=>{}],
    ['reviewer',rows=>{rows.get(scan('renewal')).objectIdentity.generation='2';}],
    ['reviewer',rows=>{rows.get(scan('renewal')).trusted=false;}],
    ['reviewer',rows=>{rows.get(scan('renewal')).result='infected';}],
    ['reviewer',rows=>{rows.get(sub('renewal')).uploadState='awaiting-upload';}],
    ['reviewer',rows=>{rows.get(sub('renewal')).employeeId='another';}],
    ['reviewer',rows=>{rows.get(sub('renewal')).linkVersion=2;}]
  ]) {
    const {rows,workflow,commits,ready} = setup();
    await ready(); mutate(rows);
    await assert.rejects(workflow.approve({uid},'renewal'));
    assert.equal(commits.length,5);
    assert.equal(rows.has(audit('renewal')),false);
    assert.deepEqual(rows.get('employees/employee').certifications,[old]);
  }
});

test('current ownership rejects changed Auth, identity provenance, and ambiguity before writes', async ()=>{
  for (const mutate of [
    ({auth})=>{auth.get('owner').emailVerified=false;},
    ({rows})=>{rows.get('employeeIdentityClaims/employee').lockVersion=2;},
    ({rows})=>{rows.get('employeeIdentityLinks/owner').state='revoked';},
    ({rows})=>{rows.set('employees/duplicate',{emailCanonical:'owner@example.invalid'});},
    ({rows})=>{rows.get('employees/employee').archived=true;}
  ]) {
    const fixture = setup(), {rows,workflow,commits,ready} = fixture;
    await ready(); mutate(fixture);
    await assert.rejects(workflow.createPending('owner','extra',input),/OWNER_DENIED/);
    await assert.rejects(workflow.approve({uid:'reviewer'},'renewal'),/OWNER_DENIED/);
    assert.equal(commits.length,5);
    assert.equal(rows.has(audit('renewal')),false);
  }
});


test('claimed permission is single-use; exact finalization queues once and changes no employee cert', async ()=>{
  const fixture=setup();
  const grant=await fixture.claim();
  assert.equal(grant.expiresAt,'2026-11-20T12:15:00.000Z');
  assert.equal(Object.hasOwn(grant,'url'),false);
  await assert.rejects(fixture.upload.claimGrant('owner','renewal','auth-renewal'),/DENIED/);
  const receipt=await fixture.upload.finalize('owner','renewal','auth-renewal','1');
  assert.deepEqual(receipt,{submissionId:'renewal',uploadState:'finalized',reviewStatus:'pending'});
  assert.equal(fixture.calls[0].generation,'1');
  assert.equal(fixture.rows.get('employeeCertificationScanJobs/renewal').state,'queued');
  assert.equal(fixture.rows.get(authorization('auth-renewal')).state,'consumed');
  await assert.rejects(fixture.upload.finalize('owner','renewal','auth-renewal','1'),/DENIED/);
  assert.equal(fixture.calls.length,1);
  assert.deepEqual(fixture.rows.get('employees/employee').certifications,[old]);
});

test('upload window expires exactly at cutoff, retaining the reservation and no scan work', async ()=>{
  let clock=now;
  const fixture=setup(()=>clock);
  await fixture.claim();
  clock='2026-11-20T12:15:00.000Z';
  await assert.rejects(fixture.upload.finalize('owner','renewal','auth-renewal','1'),/DENIED/);
  assert.equal(fixture.calls.length,0);
  assert.equal(fixture.rows.get(authorization('auth-renewal')).state,'claimed');
  assert.equal(fixture.rows.has('employeeCertificationScanJobs/renewal'),false);
});

test('owner retirement during exact-generation inspection halts finalization safely', async ()=>{
  const fixture=setup();
  await fixture.claim();
  fixture.afterInspect=()=>{fixture.auth.get('owner').disabled=true;};
  await assert.rejects(fixture.upload.finalize('owner','renewal','auth-renewal','1'),/DENIED/);
  assert.equal(fixture.rows.get(sub('renewal')).uploadState,'grant-claimed');
  assert.equal(fixture.rows.has('employeeCertificationScanJobs/renewal'),false);
});

test('scanner admission uses verifier; clean records are single-write and Office remains separate', async ()=>{
  const fixture=setup();
  await fixture.finalize();
  await assert.rejects(fixture.upload.recordScan({result:'clean'}),/DENIED/);
  await assert.rejects(fixture.workflow.approve({uid:'reviewer'},'renewal'),/DENIED/);
  assert.equal(fixture.rows.get('employeeCertificationScanJobs/renewal').state,'queued');
  const job=fixture.rows.get('employeeCertificationScanJobs/renewal');
  fixture.verifiedRequest=Object.freeze({});
  fixture.report={...job,result:'clean',verifiedUntil:'2026-11-20T12:05:00.000Z'};
  assert.deepEqual(await fixture.upload.recordScan(fixture.verifiedRequest),{submissionId:'renewal',recorded:true});
  await assert.rejects(fixture.upload.recordScan(fixture.verifiedRequest),/DENIED/);
  assert.equal(fixture.rows.get(sub('renewal')).reviewStatus,'pending');
  assert.deepEqual(fixture.rows.get('employees/employee').certifications,[old]);
});

for (const result of ['infected','error']) test('terminal '+result+' result remains held and does not replace the current cert', async ()=>{
  const fixture=setup();
  await fixture.ready('renewal',result);
  await assert.rejects(fixture.workflow.approve({uid:'reviewer'},'renewal'));
  assert.equal(fixture.rows.get(scan('renewal')).result,result);
  assert.deepEqual(fixture.rows.get('employees/employee').certifications,[old]);
});

test('inspection must be for the requested immutable generation and finish within the upload window', async ()=>{
  let clock=now;
  const fixture=setup(()=>clock);
  await fixture.claim();
  fixture.inspectionReceipt={generation:'2'};
  await assert.rejects(fixture.upload.finalize('owner','renewal','auth-renewal','1'),/DENIED/);
  fixture.inspectionReceipt={};
  fixture.afterInspect=()=>{clock='2026-11-20T12:15:00.000Z';};
  await assert.rejects(fixture.upload.finalize('owner','renewal','auth-renewal','1'),/DENIED/);
  assert.equal(fixture.commits.length,3);
  assert.equal(fixture.rows.has('employeeCertificationScanJobs/renewal'),false);
});

test('verified scanner report must bind the exact queued object and remain valid at commit', async ()=>{
  const fixture=setup();
  await fixture.finalize();
  const job=fixture.rows.get('employeeCertificationScanJobs/renewal');
  fixture.verifiedRequest=Object.freeze({});
  fixture.report={...job,result:'clean',verifiedUntil:'2026-11-20T12:05:00.000Z',
    objectIdentity:{...job.objectIdentity,generation:'2'}};
  await assert.rejects(fixture.upload.recordScan(fixture.verifiedRequest),/DENIED/);
  fixture.report={...job,result:'clean',verifiedUntil:now};
  await assert.rejects(fixture.upload.recordScan(fixture.verifiedRequest),/DENIED/);
  assert.equal(fixture.rows.has(scan('renewal')),false);
  assert.equal(fixture.rows.get('employeeCertificationScanJobs/renewal').state,'queued');
});
test('inactive host composes real policy bindings with fake private signing, exact stream, callback and Office', async ()=>{
  const fixture=setup();
  const {host, ownerAuth, officeAuth, bytes, bucket, calls} = hostFixture(fixture);
  await host.createPending(ownerAuth,'renewal',{...input,size:bytes.length});
  assert.deepEqual(await host.reserve(ownerAuth,'renewal','grant'),{submissionId:'renewal',uploadState:'reserved'});
  const grant=await host.prepareUpload(ownerAuth,'renewal','grant');
  assert.equal(grant.method,'PUT');
  assert.equal(grant.headers['x-goog-if-generation-match'],'0');
  assert.equal(calls[0].value.bucket,bucket);
  assert.equal(calls[0].value.contentLength,bytes.length);
  assert.equal(calls[0].value.path,'quarantine/employeeCertifications/employee/renewal.pdf');
  await host.finalize(ownerAuth,'renewal','grant','42');
  assert.deepEqual(calls.slice(1).map(x=>[x.op,x.value.generation]),[['metadata','42'],['stream','42']]);
  const job=fixture.rows.get('employeeCertificationScanJobs/renewal');
  const digest=createHash('sha256').update(bytes).digest('hex');
  assert.equal(job.objectIdentity.sha256,digest);
  const report=Object.fromEntries(['authorizationId','submissionId','ownerUid','employeeId','linkVersion','lockVersion','objectIdentity'].map(k=>[k,job[k]]));
  const rawBody=Buffer.from(JSON.stringify({...report,kind:'employee-certification-source-scan-v1',result:'clean'}));
  await host.recordScan({method:'POST',rawBody,rawHeaders:['Authorization','Bearer synthetic.only.token']});
  assert.equal((await host.ownProjection(ownerAuth)).pendingCertifications.length,1);
  await assert.rejects(host.approve({...officeAuth,token:{...officeAuth.token,firebase:undefined}},'renewal'),/unavailable/);
  await host.approve(officeAuth,'renewal');
  const approved=await host.ownProjection(ownerAuth);
  assert.equal(approved.currentCertifications[0].expirationDate,'2027-11-01');
  assert.equal(approved.certificationHistory[0].expirationDate,old.expirationDate);
  assert.equal(approved.pendingCertifications.length,0);
});

test('host holds an issued receipt if the verified session retires while signing',async()=>{
  const fixture=setup();
  const {host,ownerAuth,bytes,calls}=hostFixture(fixture,{
    afterSign:()=>{fixture.auth.get('owner').tokensValidAfterTime='2026-11-20T12:00:00.000Z';}
  });
  await host.createPending(ownerAuth,'renewal',{...input,size:bytes.length});
  await host.reserve(ownerAuth,'renewal','grant');
  await assert.rejects(host.prepareUpload(ownerAuth,'renewal','grant'),/unavailable/);
  assert.equal(calls.length,1);
  assert.equal(fixture.rows.get(sub('renewal')).uploadState,'grant-claimed');
});

test('host storage adapters refuse an inconsistent signer receipt and a short pinned stream',async()=>{
  const fixture=setup();
  const corrupt=hostFixture(fixture,{signResult:{ifGenerationMatch:'1'}});
  await corrupt.host.createPending(corrupt.ownerAuth,'first',{...input,size:corrupt.bytes.length});
  await corrupt.host.reserve(corrupt.ownerAuth,'first','first-grant');
  await assert.rejects(corrupt.host.prepareUpload(corrupt.ownerAuth,'first','first-grant'),/unavailable/);
  const short=hostFixture(fixture,{truncate:true});
  await short.host.createPending(short.ownerAuth,'second',{...input,size:short.bytes.length});
  await short.host.reserve(short.ownerAuth,'second','second-grant');
  await short.host.prepareUpload(short.ownerAuth,'second','second-grant');
  await assert.rejects(short.host.finalize(short.ownerAuth,'second','second-grant','42'),/unavailable/);
  assert.equal(fixture.rows.has('employeeCertificationScanJobs/second'),false);
});

test('host scanner adapter accepts only the configured, verified employee scan principal', async()=>{
  const fixture=setup();
  const {host,ownerAuth,bytes}=hostFixture(fixture,{principal:'different@example.invalid'});
  await host.createPending(ownerAuth,'renewal',{...input,size:bytes.length});
  await host.reserve(ownerAuth,'renewal','grant');
  await host.prepareUpload(ownerAuth,'renewal','grant');
  await host.finalize(ownerAuth,'renewal','grant','42');
  const job=fixture.rows.get('employeeCertificationScanJobs/renewal');
  const report=Object.fromEntries(['authorizationId','submissionId','ownerUid','employeeId','linkVersion','lockVersion','objectIdentity'].map(k=>[k,job[k]]));
  await assert.rejects(host.recordScan({method:'POST',rawBody:Buffer.from(JSON.stringify({...report,
    kind:'employee-certification-source-scan-v1',result:'clean'})),rawHeaders:['Authorization','Bearer synthetic.only.token']}),/unavailable/);
  assert.equal(fixture.rows.has(scan('renewal')),false);
});

function hostFixture(fixture, options={}) {
  const bytes=Buffer.from('%PDF-synthetic\n');
  const calls=[], bucket='synthetic-private-bucket';
  const nowSeconds=Date.parse(now)/1000;
  for (const user of fixture.auth.values()) user.tokensValidAfterTime='2026-11-20T11:00:00.000Z';
  const officeUser={uid:'reviewer',email:'reviewer@example.invalid',emailVerified:true,disabled:false,
    tokensValidAfterTime:'2026-11-20T11:00:00.000Z',multiFactor:{enrolledFactors:[{uid:'mfa',factorId:'phone'}]}};
  fixture.auth.set('reviewer',officeUser);
  fixture.rows.set('users/reviewer',{uid:officeUser.uid,email:officeUser.email,role:'office',accessLevel:'office',
    disabled:false,accountState:'active',sensitiveVaultAccess:true});
  const tokenFor=(user)=>({uid:user.uid,token:{email:user.email,email_verified:true,auth_time:nowSeconds-60,iat:nowSeconds-30,exp:nowSeconds+600}});
  const ownerAuth=tokenFor(fixture.auth.get('owner')), officeAuth=tokenFor(officeUser);
  officeAuth.token.firebase={sign_in_second_factor:'phone',second_factor_identifier:'mfa'};
  const scannerPrincipal='employee-scanner@example.invalid';
  let signed;
  const storage={bucket,uploadOrigin:'https://upload.example.invalid',async signCreateOnly(value){
    calls.push({op:'sign',value}); signed=value;
    await options.afterSign?.();
    return {...value,url:'https://upload.example.invalid/synthetic?receipt=opaque',...options.signResult};
  },async readGenerationMetadata(value){
    calls.push({op:'metadata',value});
    return {...value,size:bytes.length,contentType:signed.contentType,createdAt:now,custom:signed.metadata};
  },async streamGeneration(value){
    calls.push({op:'stream',value});
    return {...value,chunks:(async function*(){yield bytes.subarray(0,2);if(!options.truncate)yield bytes.subarray(2);})()};
  }};
  const scanner={scannerPrincipal,async verifyRequest({rawHeaders}){
    assert.deepEqual(rawHeaders,['Authorization','Bearer synthetic.only.token']);
    return {principal: options.principal || scannerPrincipal, expiresAtMillis:Date.parse(now)+600000};
  }};
  const host=hostCandidate.createEmployeeCertificationHost({db:fixture.db,authApi:fixture.authApi,now:()=>now,storage,scanner,
    bindEmployeeSession:sessionService.bindLinkedFieldSessionAuth,
    createReviewActor:({authApi,readProfile,nowSeconds})=>officeActor.createSensitiveVaultActorCandidate({
      authApi,readProfile,now:nowSeconds,readActivationMode:()=> 'enabled'
    })
  });
  return {host,ownerAuth,officeAuth,bytes,bucket,calls};
}

const fullFixtures=[
  {ownerUid:'owner',employeeId:'employee',submissionId:'first',authorizationId:'grant-first'},
  {ownerUid:'other',employeeId:'another',submissionId:'second',authorizationId:'grant-second'}
];
function fullDraft(fixture,{mode='synthetic-fixture-only', active=()=>true}={}) {
  const {ownerAuth,officeAuth}=hostFixture(fixture);
  const other=fixture.auth.get('other');
  const otherAuth={...ownerAuth,uid:other.uid,token:{...ownerAuth.token,email:other.email}};
  const bucketName='pal-safety-hub-staging-test-employee-cert', calls=[], signed=new Map();
  const bytes=Buffer.from('%PDF-synthetic\n');
  const bucket={name:bucketName,file(path,options) {
    return {
      async getSignedUrl(request) {
        calls.push('sign');
        assert.equal(options,undefined);
        const {extensionHeaders:h,expires,action,version}=request;
        assert.equal(h['x-goog-if-generation-match'],'0');
        assert.equal(h['content-length'],String(bytes.length));
        assert.equal(expires,Date.parse(now)+900000);
        assert.equal(action,'write'); assert.equal(version,'v4');
        signed.set(path,request);
        const headers=['host','content-type',...Object.keys(h)].sort().join(';');
        return ['https://storage.googleapis.com/'+bucketName+'/'+path+'?X-Goog-SignedHeaders='+encodeURIComponent(headers)+'&X-Goog-Signature=fixture'];
      },
      async getMetadata() {
        calls.push('meta');
        assert.equal(options?.generation,42);
        const r=signed.get(path);
        const metadata=Object.fromEntries(Object.entries(r.extensionHeaders)
          .filter(([k])=>k.startsWith('x-goog-meta-')).map(([k,v])=>[k.slice(12),v]));
        return [{bucket:bucketName,name:path,generation:'42',size:String(bytes.length),contentType:r.contentType,
          cacheControl:r.extensionHeaders['cache-control'],timeCreated:now,metadata}];
      },
      createReadStream(opts) {
        assert.deepEqual(opts,{validation:'crc32c',decompress:false});
        assert.equal(options?.generation,42);
        calls.push('stream');
        return (async function*(){yield bytes.subarray(0,3);yield bytes.subarray(3);})();
      }
    };
  }};
  const scannerPrincipal='employee-scanner@example.invalid';
  let scannerResult='clean';
  const handler=fullStaging.createEmployeeCertificationFullStagingDraft({
    now:()=>now,readRuntime:()=>active()?{projectId:'pal-safety-hub-staging',serviceId:'pal-employee-cert-validation',mode,
      bucketName,startsAt:now,expiresAt:'2026-11-20T12:25:00.000Z'}:null,
    fixtures:fullFixtures,officeUid:'reviewer',bucket,bucketName,db:fixture.db,authApi:fixture.authApi,
    bindEmployeeSession:sessionService.bindLinkedFieldSessionAuth,
    createReviewActor:({authApi,readProfile,nowSeconds})=>officeActor.createSensitiveVaultActorCandidate({
      authApi,readProfile,now:nowSeconds,readActivationMode:()=> 'enabled'
    }),
    scanner:{scannerPrincipal,async verifyRequest({rawHeaders}){
      assert.deepEqual(rawHeaders,['Authorization','Bearer fake.scanner.token']);
      return {principal:scannerPrincipal,expiresAtMillis:Date.parse(now)+600000};
    }},
    readJob:async sid=>structuredClone(fixture.rows.get('employeeCertificationScanJobs/'+sid)),
    scanBytes:async input=>{calls.push('scan');assert.deepEqual(input,bytes);return scannerResult;},
    sendVerifiedReport:raw=>handler.recordScan({method:'POST',rawHeaders:['Authorization','Bearer fake.scanner.token'],
      rawBody:Buffer.from(JSON.stringify(raw))})
  });
  return {handler,ownerAuth,otherAuth,officeAuth,calls,bytes,setScanResult:result=>{scannerResult=result;}};
}

test('staging full draft runs one clean and one held fixture through private ports and separate MFA approval', async()=>{
  const fixture=setup(), stage=fullDraft(fixture);
  for (const [auth, sid, result] of [[stage.ownerAuth,'first','clean'],[stage.otherAuth,'second','infected']]) {
    const request={auth};stage.setScanResult(result);
    await stage.handler.createPending({...request,data:{certificate:{...input,size:stage.bytes.length}}});
    await stage.handler.reserve(request);
    const issued=await stage.handler.prepareUpload(request);
    assert.equal(issued.headers['x-goog-if-generation-match'],'0');
    await stage.handler.finalize({...request,data:{generation:'42'}});
    assert.deepEqual(await stage.handler.runQueuedScan(sid),{submissionId:sid,reported:true});
  }
  await stage.handler.approve({auth:stage.officeAuth,data:{submissionId:'first'}});
  await assert.rejects(stage.handler.approve({auth:stage.officeAuth,data:{submissionId:'second'}}),/unavailable/);
  assert.equal(fixture.rows.get(sub('first')).reviewStatus,'approved');
  assert.equal(fixture.rows.get(sub('second')).reviewStatus,'pending');
  assert.equal(fixture.rows.get(scan('second')).result,'infected');
  assert.equal(fixture.rows.get('employees/employee').certifications.length,2);
  assert.deepEqual(fixture.rows.get('employees/another').certifications,[old]);
  const owner=await stage.handler.ownProjection({auth:stage.ownerAuth});
  const other=await stage.handler.ownProjection({auth:stage.otherAuth});
  assert.equal(owner.currentCertifications[0].expirationDate,input.expirationDate);
  assert.equal(owner.certificationHistory[0].expirationDate,old.expirationDate);
  assert.equal(other.currentCertifications[0].expirationDate,old.expirationDate);
  assert.equal(other.pendingCertifications.length,1);
  assert.equal(fixture.commits.flat().length,23);
});

test('staging full draft fails closed outside scoped pinned fixture and re-linked owner',async()=>{
  const fixture=setup(), off=fullDraft(fixture,{mode:'disabled'});
  await assert.rejects(off.handler.reserve({auth:off.ownerAuth}),/unavailable/);
  assert.equal(off.calls.length,0);
  const stage=fullDraft(fixture);
  await assert.rejects(stage.handler.createPending({auth:stage.ownerAuth,data:{submissionId:'second',
    certificate:{...input,size:stage.bytes.length}}}),/unavailable/);
  fixture.rows.get('employeeIdentityLinks/owner').employeeId='another';
  await assert.rejects(stage.handler.createPending({auth:stage.ownerAuth,data:{certificate:{...input,size:stage.bytes.length}}}),/unavailable/);
  assert.deepEqual(fixture.commits,[]);
  assert.equal(stage.calls.length,0);
});
