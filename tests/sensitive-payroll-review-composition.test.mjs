// Complete inactive LOCAL composition, synthetic Auth/transaction/DOM ports.
// This is not Firebase token verification, HTTP, browser, SDK or rules proof.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {createSensitivePayrollReviewPage} from '../assets/js/security/sensitive-payroll-review-page.js';
import {payrollReviewFixture} from './helpers/sensitive-payroll-review-fixture.mjs';
const require=createRequire(import.meta.url);
const {createSensitivePayrollReviewRuntimeCandidate}=require('../functions/sensitive-payroll-review-runtime-candidate.js');
class HttpsError extends Error {constructor(code,message){super(message);this.code=code;}}
const selection={projectId:'project-1',payrollId:'payroll-1'};
const input={purpose:'Synthetic payroll processing',correlationId:'synthetic-composed-review-1'};
function fixture(){
  const f=payrollReviewFixture(),app={options:{projectId:'pal-safety-hub-staging'}};
  const auth={app,currentUser:{uid:f.uid}},adminAuth={...f.options.authApi,app},db={...f.options.db,projectId:app.options.projectId};
  let observer,requests=0,providers=0,transport=reply=>reply,mode='enabled',stopped=0;
  const container={hidden:true,children:[],replaceChildren(...nodes){this.children=nodes;},setAttribute(){}},document={createElement:()=>({children:[],textContent:'',appendChild(n){this.children.push(n);}})};
  const runtime=createSensitivePayrollReviewRuntimeCandidate({app,getFirestore:a=>{assert.equal(a,app);providers++;return db;},getAuth:a=>{assert.equal(a,app);providers++;return adminAuth;},
    onCall:(caps,handler)=>{assert.equal(caps.maxInstances,1);assert.equal(caps.region,'us-central1');return handler;},HttpsError,
    now:f.options.now,readActivationMode:()=>mode,serverTimestamp:f.options.serverTimestamp,
    serviceAccount:'pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com'});
  const pageOptions={app,auth,document,container,readActivationMode:()=>mode,onIdTokenChanged:(a,next)=>{assert.equal(a,auth);observer=next;next(auth.currentUser);return()=>stopped++;},
    getFunctions:(a,region)=>{assert.equal(a,app);assert.equal(region,'us-central1');return {app};},httpsCallable:(_,name)=>{
      assert.equal(name,'getSensitivePayrollReviewV1');return async data=>{requests++;
        // Only this SYNTHETIC transport supplies the server auth context; data
        // cannot supply it. Real signature/MFA provider validation is UNRUN.
        const reply=await runtime[name]({auth:structuredClone(f.auth),data});return {data:await transport(reply)};
      };
    }};
  return {f,auth,container,runtime,pageOptions,make:()=>createSensitivePayrollReviewPage(pageOptions),counts:()=>({requests,providers,stopped}),
    text:()=>JSON.stringify(container.children),transport:fn=>transport=fn,setMode:value=>mode=value,
    change:uid=>{auth.currentUser=uid?{uid}:null;observer(auth.currentUser);}};
}

test('page runtime callable and audited service compose for entitled Office and Admin without private record writes',async()=>{
  for(const role of ['office','admin']){
    const p=fixture();p.f.profile.role=role;p.f.profile.accessLevel=role;
    if(role==='admin')p.f.profile.sensitiveVaultAccess=false;
    const before=structuredClone(p.f.payroll),page=p.make();assert.deepEqual(p.counts(),{requests:0,providers:0,stopped:0});
    assert.equal(page.selectPayroll(selection),true);assert.deepEqual(await page.open(input),{status:'ready'});
    assert.match(p.text(),/SSN last four 0000/);assert.equal(p.f.audits().filter(row=>row.decision==='allowed').length,1);
    assert.deepEqual(p.f.docs.get('sensitivePayrollForms/payroll-1'),before);
    assert.equal([...p.f.docs.keys()].filter(path=>path.startsWith('sensitivePayrollForms/')).length,1);
    assert.ok([...p.f.docs.keys()].every(path=>path.startsWith('users/')||path.startsWith('sensitivePayrollForms/')||path.startsWith('sensitiveVaultAudit')));
    page.close();assert.equal(p.container.hidden,true);assert.equal(p.text(),'[]');
  }
});

test('composed server rejects unentitled ordinary roles missing MFA expired tokens and revoked accounts',async()=>{
  for(const mutate of [
    p=>{p.f.profile.sensitiveVaultAccess=false;},
    p=>{p.f.profile.role='foreman';p.f.profile.accessLevel='foreman';},
    p=>{delete p.f.auth.token.firebase.sign_in_second_factor;},
    p=>{p.f.auth.token.exp=999;},
    p=>{p.f.user.disabled=true;},
    p=>{p.f.user.tokensValidAfterTime=new Date(960000).toISOString();}
  ]){
    const p=fixture();mutate(p);const page=p.make();assert.equal(page.selectPayroll(selection),true);
    assert.deepEqual(await page.open(input),{status:'unavailable'});assert.equal(p.text(),'[]');assert.equal(p.container.hidden,true);
    assert.equal(p.f.audits().filter(row=>row.decision==='allowed').length,0);assert.equal(p.counts().requests,1);page.close();
  }
});

test('composed audit commit failure never returns private rows or a ready status',async()=>{
  const p=fixture();p.f.failAudit();const page=p.make();page.selectPayroll(selection);
  assert.deepEqual(await page.open(input),{status:'unavailable'});assert.equal(p.text(),'[]');assert.equal(p.f.audits().length,0);
  assert.equal(p.f.writes(),0);assert.equal(p.counts().requests,1);page.close();
});

test('lost response after actual local audit commit preserves private source and reconstruction needs explicit read',async()=>{
  const p=fixture(),before=structuredClone(p.f.payroll);p.transport(()=>{throw Error('PRIVATE simulated lost acknowledgement');});
  const old=p.make();old.selectPayroll(selection);assert.deepEqual(await old.open(input),{status:'unavailable'});
  assert.equal(p.f.audits().filter(row=>row.decision==='allowed').length,1);assert.equal(p.text(),'[]');old.close();
  p.transport(reply=>reply);const fresh=p.make();assert.equal(p.counts().requests,1);
  assert.deepEqual(await fresh.open(input),{status:'unavailable'});assert.equal(p.counts().requests,1);
  fresh.selectPayroll(selection);assert.deepEqual(await fresh.open(input),{status:'ready'});assert.equal(p.counts().requests,2);
  assert.deepEqual(p.f.docs.get('sensitivePayrollForms/payroll-1'),before);
  assert.equal([...p.f.docs.keys()].filter(path=>path.startsWith('sensitivePayrollForms/')).length,1);fresh.close();
});

test('account project and activation transitions after audited reply cannot surface obsolete private rows',async()=>{
  for(const transition of [
    (p)=>p.change(null),
    (p)=>{p.change('other-reviewer');p.change(p.f.uid);},
    (_,page)=>page.selectPayroll({projectId:'project-2',payrollId:'payroll-2'}),
    p=>p.setMode('disabled'),
    (_,page)=>page.close()
  ]){
    const p=fixture();let release,entered;
    const atReply=new Promise(resolve=>entered=resolve);
    p.transport(reply=>{entered();return new Promise(resolve=>release=()=>resolve(reply));});
    const page=p.make();page.selectPayroll(selection);const pending=page.open(input);await atReply;
    assert.equal(p.f.audits().filter(row=>row.decision==='allowed').length,1);
    transition(p,page);release();assert.deepEqual(await pending,{status:'unavailable'});
    assert.equal(p.text(),'[]');assert.equal(p.container.hidden,true);assert.equal(p.counts().requests,1);page.close();
  }
});
