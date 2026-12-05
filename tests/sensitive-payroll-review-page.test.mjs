import test from 'node:test';
import assert from 'node:assert/strict';
import {createSensitivePayrollReviewPage} from '../assets/js/security/sensitive-payroll-review-page.js';
import {payrollReviewFixture} from './helpers/sensitive-payroll-review-fixture.mjs';
const selection={projectId:'project-1',payrollId:'payroll-1'},input={purpose:'Synthetic payroll processing',correlationId:'synthetic-payroll-page-1'};
function fixture(){
  let onStatus=()=>{},onRender=()=>{};
  const f=payrollReviewFixture(),app={options:{projectId:'pal-safety-hub-staging'}},auth={app,currentUser:{uid:f.uid}},container={hidden:true,children:[],attributes:{},replaceChildren(...nodes){this.children=nodes;if(nodes.length)onRender();},setAttribute(k,v){this.attributes[k]=v;onStatus(v);}},document={createElement:()=>({textContent:'',children:[],appendChild(n){this.children.push(n);}})};
  let observer,requests=0,providers=0,closed=0,mode='enabled',reply=data=>f.make().readPayroll({auth:structuredClone(f.auth),data});
  const options={app,auth,container,document,readActivationMode:()=>mode,onIdTokenChanged:(a,next)=>{assert.equal(a,auth);observer=next;next(auth.currentUser);return()=>closed++;},getFunctions:(a,region)=>{assert.equal(a,app);assert.equal(region,'us-central1');providers++;return {};},httpsCallable:(_,route)=>{assert.equal(route,'getSensitivePayrollReviewV1');return async data=>{requests++;return {data:await reply(data)};};}};
  return {f,options,app,auth,container,text:()=>JSON.stringify(container.children),counts:()=>({requests,providers,closed}),mode:m=>mode=m,reply:fn=>reply=fn,onStatus:fn=>onStatus=fn,onRender:fn=>onRender=fn,change:uid=>{auth.currentUser=uid?{uid}:null;observer(auth.currentUser);}};
}
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};
// Synthetic response ports exercise page/client/DOM epochs, not real Auth or HTTP.
const response=name=>({status:'payroll-review-ready',record:{...selection,id:selection.payrollId,workDate:'2026-11-01',documentData:{rows:[{workerName:name,ssnLast4:'0000',totalHours:'8'}]}}});
const snapshot=p=>({text:p.text(),hidden:p.container.hidden,attributes:{...p.container.attributes}});

test('page failure recovery rejects silent UID drift during activation and needs fresh observed identity',async()=>{
  const p=fixture(),activation=p.options.readActivationMode,attribute=p.container.setAttribute.bind(p.container);
  let armed=false,drifted=false;
  p.options.readActivationMode=()=>{if(armed){armed=false;drifted=true;p.auth.currentUser={uid:'other-reviewer'};}return activation();};
  const page=createSensitivePayrollReviewPage(p.options);assert.equal(page.selectPayroll(selection),true);
  p.container.setAttribute=(key,value)=>{attribute(key,value);if(key==='aria-busy'&&value==='false')armed=true;};
  p.reply(()=>{throw Error('PRIVATE provider failure');});assert.deepEqual(await page.open(input),{status:'unavailable'});
  assert.equal(drifted,true);assert.equal(p.text(),'[]');assert.equal(p.container.hidden,true);assert.equal(p.counts().requests,1);
  p.container.setAttribute=attribute;p.auth.currentUser={uid:p.f.uid};
  assert.equal(page.selectPayroll(selection),false);assert.deepEqual(await page.open(input),{status:'unavailable'});assert.equal(p.counts().requests,1);
  p.change(p.f.uid);p.reply(()=>response('NEW OBSERVED VIEW'));assert.equal(page.selectPayroll(selection),true);
  assert.deepEqual(await page.open(input),{status:'ready'});assert.equal(p.counts().requests,2);assert.match(p.text(),/NEW OBSERVED VIEW/);page.close();
});

test('account B explicit display survives account A late success and failure with unchanged DOM status',async()=>{
  for(const fail of [false,true]){
    const p=fixture(),old=deferred();p.reply(()=>old.promise);
    const page=createSensitivePayrollReviewPage(p.options);assert.equal(page.selectPayroll(selection),true);const pending=page.open(input);
    p.change('reviewer-B');assert.equal(p.text(),'[]');assert.equal(p.counts().requests,1);
    p.reply(()=>response('SYNTHETIC B'));assert.equal(page.selectPayroll(selection),true);assert.deepEqual(await page.open(input),{status:'ready'});
    const before=snapshot(p);assert.match(before.text,/SYNTHETIC B/);assert.equal(before.hidden,false);assert.equal(before.attributes['aria-busy'],'false');
    fail?old.reject(Error('PRIVATE old provider failure')):old.resolve(response('SYNTHETIC A'));
    assert.deepEqual(await pending,{status:'unavailable'});assert.deepEqual(snapshot(p),before);assert.equal(p.counts().requests,2);page.close();
  }
});

test('signout clears A immediately and B failed explicit refresh cannot restore A or retry',async()=>{
  const p=fixture();p.reply(()=>response('SYNTHETIC A'));const page=createSensitivePayrollReviewPage(p.options);
  assert.equal(page.selectPayroll(selection),true);assert.deepEqual(await page.open(input),{status:'ready'});assert.match(p.text(),/SYNTHETIC A/);
  p.change(null);assert.equal(p.text(),'[]');assert.equal(p.container.hidden,true);assert.equal(p.counts().requests,1);
  p.change('reviewer-B');assert.equal(p.text(),'[]');assert.equal(p.counts().requests,1);
  const next=deferred();p.reply(()=>next.promise);assert.equal(page.selectPayroll(selection),true);const pending=page.open(input);
  assert.equal(p.text(),'[]');assert.equal(p.container.attributes['aria-busy'],'true');next.reject(Error('PRIVATE provider token'));
  assert.deepEqual(await pending,{status:'unavailable'});assert.equal(p.text(),'[]');assert.equal(p.container.hidden,true);assert.equal(p.container.attributes['aria-busy'],'false');
  await Promise.resolve();assert.equal(p.counts().requests,2);assert.deepEqual(await page.open(input),{status:'unavailable'});assert.equal(p.counts().requests,2);page.close();
});

test('synchronous Auth selection and close during loading render and ready cannot report stale readiness',async()=>{
  for(const stage of ['loading','render','ready'])for(const transition of ['auth','selection','close']){
    const p=fixture();p.reply(()=>response('SYNTHETIC OLD'));const page=createSensitivePayrollReviewPage(p.options);assert.equal(page.selectPayroll(selection),true);
    let fired=false;const change=()=>{if(fired)return;fired=true;if(transition==='auth')p.change('reviewer-B');if(transition==='selection')page.selectPayroll({...selection,payrollId:'payroll-2'});if(transition==='close')page.close();};
    if(stage==='render')p.onRender(change);else p.onStatus(busy=>{if(stage==='loading'?busy==='true':busy==='false'&&p.container.hidden===false)change();});
    assert.deepEqual(await page.open(input),{status:'unavailable'},stage+' '+transition);assert.equal(fired,true);assert.equal(p.text(),'[]');assert.equal(p.container.hidden,true);assert.equal(p.container.attributes['aria-busy'],'false');
    assert.equal(p.counts().requests,stage==='loading'?0:1);page.close();assert.equal(p.counts().closed,1);
  }
});

test('reentrant account B explicit open during A status or render retains the newer request and display',async()=>{
  for(const stage of ['loading','render','ready']){
    const p=fixture();p.reply(()=>response('SYNTHETIC A'));const page=createSensitivePayrollReviewPage(p.options);assert.equal(page.selectPayroll(selection),true);
    let newer,fired=false;const change=()=>{if(fired)return;fired=true;p.change('reviewer-B');p.reply(()=>response('SYNTHETIC B'));assert.equal(page.selectPayroll(selection),true);newer=page.open(input);};
    if(stage==='render')p.onRender(change);else p.onStatus(busy=>{if(stage==='loading'?busy==='true':busy==='false'&&p.container.hidden===false)change();});
    const old=page.open(input);assert.deepEqual(await old,{status:'unavailable'});assert.equal(fired,true);assert.deepEqual(await newer,{status:'ready'});
    assert.match(p.text(),/SYNTHETIC B/);assert.doesNotMatch(p.text(),/SYNTHETIC A/);assert.equal(p.container.hidden,false);assert.equal(p.container.attributes['aria-busy'],'false');assert.equal(p.counts().requests,stage==='loading'?1:2);page.close();
  }
});
test('inactive page composes actual server policy with SDK-shaped ports and literal private DOM only after explicit review',async()=>{
  const p=fixture(),page=createSensitivePayrollReviewPage(p.options);assert.equal(p.counts().requests,0);assert.equal(page.selectPayroll(selection),true);assert.equal(p.counts().requests,0);
  assert.deepEqual(await page.open(input),{status:'ready'});assert.match(p.text(),/SSN last four 0000/);assert.equal(p.f.audits().length,1);
  p.change(null);assert.equal(p.container.hidden,true);assert.equal(p.text(),'[]');page.close();assert.equal(p.counts().closed,1);
});
test('wrong app Auth binding wrong project and disabled activation refuse before observer or provider construction',()=>{
  for(const mutate of [p=>p.auth.app={options:{projectId:'pal-safety-hub-staging'}},p=>p.app.options.projectId='pal-safety-hub',p=>p.mode('disabled')]){
    const p=fixture();let observed=0;p.options.onIdTokenChanged=()=>{observed++;};mutate(p);assert.throws(()=>createSensitivePayrollReviewPage(p.options),/PAYROLL_REVIEW_UNAVAILABLE/);assert.equal(observed,0);assert.equal(p.counts().providers,0);
  }
});
test('late account replies and silent cross-app drift cannot render private rows or dispatch another request',async()=>{
  const p=fixture();let release;p.reply(()=>new Promise(resolve=>{release=resolve;}));const page=createSensitivePayrollReviewPage(p.options);page.selectPayroll(selection);const pending=page.open(input);
  p.change('other-reviewer');release({status:'payroll-review-ready',record:{id:'payroll-1',projectId:'project-1',workDate:'2026-11-01',documentData:{rows:[{workerName:'PRIVATE OLD',ssnLast4:'0000',totalHours:'8'}]}}});
  assert.deepEqual(await pending,{status:'unavailable'});assert.doesNotMatch(p.text(),/PRIVATE OLD/);assert.equal(p.container.hidden,true);
  page.selectPayroll(selection);p.auth.app={};assert.deepEqual(await page.open(input),{status:'unavailable'});assert.equal(p.counts().requests,1);page.close();
});
test('server revocation is enforced and provider failures reveal neither raw errors nor cached private content',async()=>{
  const p=fixture(),page=createSensitivePayrollReviewPage(p.options);page.selectPayroll(selection);assert.equal((await page.open(input)).status,'ready');
  p.f.profile.sensitiveVaultAccess=false;assert.equal((await page.open(input)).status,'unavailable');assert.equal(p.text(),'[]');assert.equal(p.container.hidden,true);
  page.selectPayroll(selection);p.reply(()=>{throw Error('PRIVATE provider token');});assert.deepEqual(await page.open(input),{status:'unavailable'});assert.doesNotMatch(p.text(),/PRIVATE|0000/);page.close();
});
test('app activation or close changes during a pending provider reply keep actual private DOM empty',async()=>{
  for(const change of [p=>p.auth.app={},p=>p.mode('disabled'),(_,page)=>page.close()]){
    const p=fixture();let release;p.reply(()=>new Promise(resolve=>{release=resolve;}));const page=createSensitivePayrollReviewPage(p.options);page.selectPayroll(selection);const pending=page.open(input);change(p,page);
    release({status:'payroll-review-ready',record:{id:'payroll-1',projectId:'project-1',workDate:'2026-11-01',documentData:{rows:[{workerName:'PRIVATE late',ssnLast4:'0000',totalHours:'8'}]}}});
    assert.deepEqual(await pending,{status:'unavailable'});assert.equal(p.text(),'[]');assert.equal(p.container.hidden,true);page.close();assert.equal(p.counts().closed,1);
  }
});
test('provider reentry refuses cross-app dispatch and setup reentry closes the subscribed observer',async()=>{
  const p=fixture();p.options.getFunctions=()=>{p.auth.app={};return {};};const page=createSensitivePayrollReviewPage(p.options);page.selectPayroll(selection);
  assert.deepEqual(await page.open(input),{status:'unavailable'});assert.equal(p.counts().requests,0);page.close();
  const setup=fixture(),observe=setup.options.onIdTokenChanged;setup.options.onIdTokenChanged=(...args)=>{const stop=observe(...args);setup.auth.app={};return stop;};
  assert.throws(()=>createSensitivePayrollReviewPage(setup.options),/PAYROLL_REVIEW_UNAVAILABLE/);assert.equal(setup.counts().closed,1);assert.equal(setup.counts().requests,0);
});

test('Auth and selection changes inside provider construction prevent stale payroll dispatch',async()=>{
  for(const stage of ['getFunctions','httpsCallable'])for(const transition of ['switch','ABA','selection','close']){
    const p=fixture();let page;const original=p.options[stage];
    p.options[stage]=(...args)=>{const result=original(...args);
      if(transition==='switch')p.change('other-reviewer');
      if(transition==='ABA'){p.change('other-reviewer');p.change(p.f.uid);}
      if(transition==='selection')page.selectPayroll({projectId:'project-2',payrollId:'payroll-2'});
      if(transition==='close')page.close();
      return result;
    };
    page=createSensitivePayrollReviewPage(p.options);assert.equal(page.selectPayroll(selection),true);
    assert.deepEqual(await page.open(input),{status:'unavailable'});
    assert.equal(p.counts().requests,0);assert.equal(p.text(),'[]');page.close();
  }
});

test('failed private-view clearing blocks dispatch instead of overlaying old private rows',async()=>{
  const p=fixture(),page=createSensitivePayrollReviewPage(p.options);page.selectPayroll(selection);
  p.container.replaceChildren=()=>{throw Error('private DOM failure');};
  assert.deepEqual(await page.open(input),{status:'unavailable'});assert.equal(p.counts().requests,0);assert.equal(p.container.hidden,true);page.close();
});

test('lost payroll read acknowledgement preserves server records and requires explicit reselect/read after reconstruction',async()=>{
  const p=fixture(),before=structuredClone(p.f.docs.get('sensitivePayrollForms/payroll-1'));let returned=0;
  p.reply(async data=>{await p.f.make().readPayroll({auth:structuredClone(p.f.auth),data});returned++;throw Error('PRIVATE lost response after audit commit');});
  const page=createSensitivePayrollReviewPage(p.options);page.selectPayroll(selection);
  assert.deepEqual(await page.open(input),{status:'unavailable'});assert.equal(returned,1);assert.equal(p.counts().requests,1);
  assert.equal(p.text(),'[]');assert.deepEqual(p.f.docs.get('sensitivePayrollForms/payroll-1'),before);page.close();
  p.reply(data=>p.f.make().readPayroll({auth:structuredClone(p.f.auth),data}));
  const fresh=createSensitivePayrollReviewPage(p.options);assert.equal(p.counts().requests,1);assert.deepEqual(await fresh.open(input),{status:'unavailable'});assert.equal(p.counts().requests,1);
  // Same observed actor may explicitly reselect; no automatic retry and no
  // dependency on another Auth notification just to recover from a read error.
  assert.equal(fresh.selectPayroll(selection),true);assert.deepEqual(await fresh.open(input),{status:'ready'});
  assert.equal(p.counts().requests,2);assert.deepEqual(p.f.docs.get('sensitivePayrollForms/payroll-1'),before);
  assert.equal([...p.f.docs.keys()].filter(path=>path.startsWith('sensitivePayrollForms/')).length,1);fresh.close();
});

test('expired payroll auth denies and clears content with no automatic refresh; renewed auth still requires explicit selection',async()=>{
  const p=fixture(),page=createSensitivePayrollReviewPage(p.options);page.selectPayroll(selection);assert.equal((await page.open(input)).status,'ready');
  p.f.auth.token.exp=999;assert.deepEqual(await page.open(input),{status:'unavailable'});assert.equal(p.text(),'[]');assert.equal(p.counts().requests,2);
  p.f.auth.token.exp=2000;p.change(p.f.uid);assert.equal(p.counts().requests,2);assert.deepEqual(await page.open(input),{status:'unavailable'});assert.equal(p.counts().requests,2);
  p.change(p.f.uid);assert.equal(page.selectPayroll(selection),true);assert.equal((await page.open(input)).status,'ready');assert.equal(p.counts().requests,3);page.close();
});
