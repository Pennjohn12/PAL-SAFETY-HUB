import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {payrollReviewFixture} from './helpers/sensitive-payroll-review-fixture.mjs';
const require=createRequire(import.meta.url);
const {ordinaryCrewCheckin}=require('../functions/sensitive-ordinary-projection');
const denied={code:'permission-denied',message:'Protected payroll review is unavailable.'};

test('approved Admin and explicitly entitled Office can review new private payroll only with current fresh MFA and a business purpose',async()=>{
  for(const role of ['admin','office']){
    const f=payrollReviewFixture();Object.assign(f.profile,{role,accessLevel:role,sensitiveVaultAccess:role==='office'});
    const before=structuredClone(f.payroll),result=await f.make().readPayroll(f.request());
    assert.equal(result.status,'payroll-review-ready');assert.equal(result.record.documentData.rows[0].ssnLast4,'0000');
    assert.deepEqual(f.payroll,before);assert.equal(f.audits().length,1);assert.equal(f.audits()[0].decision,'allowed');
    assert.doesNotMatch(JSON.stringify(f.audits()),/Synthetic payroll processing|0000|Synthetic Worker|protected notes|second_factor|factor-1/);
    assert.equal(f.docs.get('sensitiveVaultAuditState/head').eventHash,f.audits()[0].eventHash);
  }
});

test('ordinary Office Employee Foreman disabled revoked stale MFA missing factor and request-supplied entitlement cannot gain payroll review',async()=>{
  for(const change of [f=>f.profile.sensitiveVaultAccess=false,...['employee','foreman'].map(role=>f=>Object.assign(f.profile,{role,accessLevel:role})),
    f=>f.user.disabled=true,f=>f.profile.accountState='disabled',f=>f.user.tokensValidAfterTime=new Date(999000).toISOString(),
    f=>f.auth.token.auth_time=600,f=>f.user.multiFactor.enrolledFactors=[],f=>f.auth.token.exp=999,f=>f.profile.factorOperationLock='busy']){
    const f=payrollReviewFixture();change(f);await assert.rejects(f.make().readPayroll(f.request()),denied);
    assert.ok(f.audits().every(r=>r.decision==='denied'));
  }
  const f=payrollReviewFixture(),r=f.request();r.data.sensitiveVaultAccess=true;
  await assert.rejects(f.make().readPayroll(r),denied);assert.equal(f.audits().length,0);
});

test('anonymous invalid purpose path injection unknown fields and identity-file selectors fail with fixed errors and no source mutation',async()=>{
  for(const patch of [r=>r.auth=null,r=>r.data.purpose='',r=>r.data.payrollId='../payroll-1',r=>r.data.payrollId='payroll-1\n',
    r=>r.data.correlationId+='\n',r=>r.data.collection='sensitiveIntakeVaults',r=>r.data.payrollId='missing']){
    const f=payrollReviewFixture(),r=f.request(),before=structuredClone(f.payroll);patch(r);
    await assert.rejects(f.make().readPayroll(r),denied);assert.deepEqual(f.payroll,before);
  }
});

test('entitlement removal role change session revocation and activation withdrawal during sensitive read prevent release',async()=>{
  for(const mutate of [f=>f.profile.sensitiveVaultAccess=false,f=>Object.assign(f.profile,{role:'employee',accessLevel:'employee'}),
    f=>f.user.tokensValidAfterTime=new Date(999000).toISOString(),f=>f.setMode('disabled')]){
    const f=payrollReviewFixture();let changed=false;
    f.onRead(path=>{if(path==='sensitivePayrollForms/payroll-1'&&!changed){changed=true;mutate(f);}});
    await assert.rejects(f.make().readPayroll(f.request()),denied);assert.ok(f.audits().every(a=>a.decision==='denied'));
  }
});

test('post-settlement account or entitlement change withholds contents even after an allowed access audit was committed',async()=>{
  for(const mutate of [f=>f.profile.sensitiveVaultAccess=false,f=>f.user.disabled=true]){
    const f=payrollReviewFixture();f.onSettled(staged=>{if(staged.length)mutate(f);});
    await assert.rejects(f.make().readPayroll(f.request()),denied);
    assert.ok(f.audits().some(a=>a.decision==='allowed'));assert.deepEqual(f.payroll.documentData.rows[0].ssnLast4,'0000');
  }
});

test('audit storage failure refuses private contents and malformed private schemas never become generic exports',async()=>{
  const f=payrollReviewFixture();f.failAudit();await assert.rejects(f.make().readPayroll(f.request()),denied);assert.equal(f.writes(),0);
  for(const mutate of [f=>f.payroll.documentData.bankAccountNumber='synthetic-bank',f=>f.payroll.documentData.rows[0].url='https://example.invalid/private',
    f=>f.payroll.formKey='w4',f=>f.payroll.documentData.rows[0].ssnLast4='000-00-0000',f=>f.payroll.documentData.rows[0].row=2]){
    const q=payrollReviewFixture();mutate(q);await assert.rejects(q.make().readPayroll(q.request()),denied);
  }
});

test('separation projection excludes private fields while protected review succeeds and neither path writes profile or payroll records',async()=>{
  const f=payrollReviewFixture();await f.make().readPayroll(f.request());
  const raw={confirmation:'a'.repeat(64),employeeName:'Synthetic Worker',timeIn:'07:30',timeOut:'',unionLocal:'Test Local',signature:'Synthetic Worker',confirmedFormKeys:['payroll'],projectId:'project-1',projectName:'Synthetic',workDate:'2026-10-31',submittedAt:{synthetic:true},submittedAtText:'synthetic',status:'Checked In',totalHours:'',regularHours:'',overtimeHours:'',last4Ssn:'0000',bankAccountNumber:'private'};
  assert.doesNotMatch(JSON.stringify(ordinaryCrewCheckin(raw)),/last4Ssn|0000|bankAccountNumber/);
  assert.deepEqual([...f.docs.keys()].filter(p=>!p.startsWith('sensitiveVaultAudit')),['users/reviewer-1','sensitivePayrollForms/payroll-1']);
});

test('inactive service refuses before body Auth and storage dependencies and never grants itself access',async()=>{
  const f=payrollReviewFixture();f.setMode('disabled');let touched=0;
  f.onAuth(()=>touched++);f.onRead(()=>touched++);
  await assert.rejects(f.make().readPayroll(Object.defineProperty({},'data',{get(){touched++;throw Error();}})),denied);
  assert.equal(touched,0);assert.equal(f.writes(),0);
});
