import test from 'node:test';
import assert from 'node:assert/strict';
import projection from '../functions/employee-certification-projection.js';
import snapshots from '../functions/linked-field-snapshot-providers.js';

const { createEmployeeCertificationProjection } = projection;
const { snapshotLinkedFieldAuth, snapshotLinkedFieldEmployee } = snapshots;
const paths = {
  sub: id => 'employeeCertificationSubmissions/' + id,
  scan: id => 'employeeCertificationScanEvidence/' + id,
  audit: id => 'employeeCertificationAudit/' + id
};
const denied = /EMPLOYEE_CERTIFICATION_PROJECTION_DENIED/;
const legacy = { type:'OSHA 10', title:'OSHA 10', expirationDate:'2025-11-01',
  url:'https://private.invalid/secret', objectIdentity:{path:'private'} };

function fixture() {
  const email='owner@example.invalid';
  const account={uid:'owner',email,emailVerified:true,disabled:false};
  const emp={id:'employee',emailCanonical:email,certifications:[legacy]};
  const claim={employeeId:'employee',authUid:'owner',creatorUid:'creator',approvingUid:'approver',
    state:'active',version:1,lockVersion:1};
  const rows=new Map([
    ['users/owner',{uid:'owner',email,accountState:'active',disabled:false}],
    ['employees/employee',emp],['employeeIdentityClaims/employee',claim],
    ['employeeIdentityLinks/owner',{...claim,authEmailCanonical:email,intakeId:'',
      authSnapshotHash:snapshotLinkedFieldAuth(account),employeeSnapshotHash:snapshotLinkedFieldEmployee(emp)}]
  ]);
  const reads=[];
  let now='2026-11-20T00:30:00.000Z';
  const doc=path=>({path});
  const query=(collection,clauses=[],cap)=>({
    collection,clauses,cap,
    where(field,op,value){assert.equal(op,'==');return query(collection,[...clauses,[field,value]],cap);},
    limit(n){return query(collection,clauses,n);}
  });
  const db={doc,collection:query,runTransaction:fn=>fn({
    async get(ref) {
      reads.push(ref);
      if (!ref.collection) return {exists:rows.has(ref.path),data:()=>structuredClone(rows.get(ref.path))};
      assert.ok([2,13,51].includes(ref.cap));
      const docs=[...rows].filter(([path,data])=>path.startsWith(ref.collection+'/')
        && ref.clauses.every(([field,value])=>data[field]===value)).slice(0,ref.cap)
        .map(([path,data])=>({id:path.split('/')[1],data:()=>structuredClone(data)}));
      return {size:docs.length,docs};
    }
  })};
  function seed(id,status='approved',overrides={}) {
    const path='quarantine/employeeCertifications/employee/'+id+'.pdf';
    const row={renewalVersion:1,submissionId:id,employeeId:'employee',ownerUid:'owner',linkVersion:1,
      reviewStatus:status,type:'OSHA 10',title:'OSHA 10',fileName:'cert.pdf',contentType:'application/pdf',
      size:100,issueDate:'2026-11-01',expirationDate:'2027-11-01',submittedAt:'2026-11-17T18:00:00.000Z',
      reservedObjectPath:path, uploadState:'awaiting-upload', ...overrides};
    if (status==='approved') {
      const identity={path,generation:'123',size:100,sha256:'a'.repeat(64),contentType:'application/pdf'};
      Object.assign(row,{uploadState:'finalized',objectIdentity:identity,malwareScanStatus:'clean',
        securityStatus:'clean',approvedAt:'2026-11-18T18:00:00.000Z',approvedByUid:'reviewer'});
      rows.set(paths.scan(id),{trusted:true,result:'clean',submissionId:id,objectIdentity:{...identity}});
      rows.set(paths.audit(id),{action:'employee-certification-approved',submissionId:id,employeeId:'employee',
        actorUid:'reviewer',occurredAt:row.approvedAt,objectIdentity:{...identity}});
    }
    rows.set(paths.sub(id),row);
    return row;
  }
  const read=createEmployeeCertificationProjection({db,now:()=>now,authApi:{getUser:async uid=>uid==='owner'?account:null}});
  return {account,emp,rows,reads,read,seed,setNow:value=>{now=value;}};
}

test('server-ledger approval supersedes legacy history, pending stays distinct, no sensitive transport fields',async()=>{
  const f=fixture();
  f.seed('approved');f.seed('pending','pending',{expirationDate:'2029-11-01'});
  f.emp.certifications=[legacy,{...f.rows.get(paths.sub('approved')),expirationDate:'2099-11-01'}];
  const result=await f.read('owner');
  assert.equal(result.currentCertifications.length,1);
  assert.equal(result.currentCertifications[0].expirationDate,'2027-11-01');
  assert.equal(result.pendingCertifications[0].expirationDate,'2029-11-01');
  assert.equal(result.certificationHistory[0].expirationDate,'2025-11-01');
  assert.deepEqual(Object.keys(result.currentCertifications[0]),['type','title','issueDate','expirationDate','reviewStatus']);
  assert.doesNotMatch(JSON.stringify(result),/https:|sha256|quarantine\/|employeeId|fileName/);
  assert.ok(f.reads.some(x=>x.path===paths.scan('approved')));
  assert.ok(f.reads.some(x=>x.path===paths.audit('approved')));
});

test('embedded approval cannot impersonate a server record and pending cannot replace an expired cert',async()=>{
  const f=fixture();f.seed('pending','pending');
  f.emp.certifications=[legacy,{...legacy,submissionId:'forged',renewalVersion:1,reviewStatus:'approved',expirationDate:'2099-11-01'}];
  const result=await f.read('owner');
  assert.equal(result.currentCertifications[0].expirationDate,'2025-11-01');
  assert.equal(result.currentCertifications.length,1);
  assert.equal(result.pendingCertifications.length,1);
  assert.equal(result.certificationHistory.length,0);
});

test('other employee, other owner and retired link rows are excluded by all query fences',async()=>{
  const f=fixture();
  f.seed('foreign','pending',{employeeId:'different'});
  f.seed('other','pending',{ownerUid:'different'});
  f.seed('stale','pending',{linkVersion:2});
  f.seed('current','pending');
  assert.equal((await f.read('owner')).pendingCertifications.length,1);
  assert.ok(f.reads.filter(x=>x.collection==='employeeCertificationSubmissions').every(x=>x.clauses.length===4));
});

for(const [label,mutate] of [
  ['missing evidence',f=>f.rows.delete(paths.scan('row'))],
  ['wrong scan generation',f=>{f.rows.get(paths.scan('row')).objectIdentity.generation='124';}],
  ['infected scan',f=>{f.rows.get(paths.scan('row')).result='infected';}],
  ['wrong audit actor',f=>{f.rows.get(paths.audit('row')).actorUid='different';}],
  ['wrong audit time',f=>{f.rows.get(paths.audit('row')).occurredAt='2026-11-19T00:00:00.000Z';}],
  ['wrong audit identity',f=>{f.rows.get(paths.audit('row')).objectIdentity.size=101;}],
  ['wrong reserved path',f=>{f.rows.get(paths.sub('row')).reservedObjectPath='quarantine/employeeCertifications/alien/row.pdf';}],
  ['unfinalized approval',f=>{f.rows.get(paths.sub('row')).uploadState='awaiting-upload';}],
  ['revoked link',f=>{f.rows.get('employeeIdentityLinks/owner').state='revoked';}],
  ['disabled Auth',f=>{f.account.disabled=true;}],
  ['untrusted clock',f=>f.setNow(null)]
]) test('rejects '+label,async()=>{const f=fixture();f.seed('row');mutate(f);await assert.rejects(f.read('owner'),denied);});

test('uses New York day for current selection and retains latest renewal after expiration',async()=>{
  const f=fixture();f.seed('row','approved',{issueDate:'2026-11-20'});
  assert.equal((await f.read('owner')).currentCertifications[0].expirationDate,'2025-11-01');
  f.setNow('2026-11-20T05:00:00.000Z');
  assert.equal((await f.read('owner')).currentCertifications[0].expirationDate,'2027-11-01');
  f.setNow('2028-11-20T05:00:00.000Z');
  const result=await f.read('owner');
  assert.deepEqual(result.currentCertifications.map(x=>x.expirationDate),['2027-11-01']);
  assert.deepEqual(result.certificationHistory.map(x=>x.expirationDate),['2025-11-01']);
});

for(const [status,count] of [['pending',13],['approved',51]]) test('rejects '+status+' overflow before returning partial history',async()=>{
  const f=fixture();for(let i=0;i<count;i++) f.seed('row'+i,status);
  await assert.rejects(f.read('owner'),denied);
  assert.ok(!f.reads.some(x=>x.path?.startsWith('employeeCertificationScanEvidence/')));
});
