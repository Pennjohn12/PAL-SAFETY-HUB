import test from 'node:test';
import assert from 'node:assert/strict';
import {createSensitivePayrollReviewControls} from '../assets/js/security/sensitive-payroll-review-controls.js';
import {createSensitivePayrollReviewPage} from '../assets/js/security/sensitive-payroll-review-page.js';
import {payrollReviewFixture} from './helpers/sensitive-payroll-review-fixture.mjs';
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};
function element(value=''){
  const listeners=new Map();return {value,isConnected:true,disabled:false,textContent:'',
    addEventListener(event,fn){if(!listeners.has(event))listeners.set(event,new Set());listeners.get(event).add(fn);},
    removeEventListener(event,fn){listeners.get(event)?.delete(fn);},
    fire(event){return Promise.all([...listeners.get(event)||[]].map(fn=>fn({preventDefault(){}})));},
    count(){return [...listeners.values()].reduce((n,set)=>n+set.size,0);}};
}
function fixture(){
  const f=payrollReviewFixture(),app={options:{projectId:'pal-safety-hub-staging'}},auth={app,currentUser:{uid:f.uid}};
  const container={hidden:true,children:[],attributes:{},replaceChildren(...nodes){this.children=nodes;},setAttribute(k,v){this.attributes[k]=v;}};
  const document={createElement:()=>({textContent:'',children:[],appendChild(n){this.children.push(n);}})};
  let observer,error,requests=0,stops=0,ids=0,mode='enabled',reply=data=>f.make().readPayroll({auth:structuredClone(f.auth),data});const sent=[];
  const workspace=createSensitivePayrollReviewPage({app,auth,container,document,readActivationMode:()=>mode,
    onIdTokenChanged:(_,next,fail)=>{observer=next;error=fail;next(auth.currentUser);return()=>stops++;},getFunctions:()=>({}),
    httpsCallable:()=>async data=>{requests++;sent.push({...data});return {data:await reply(data)};}});
  const projectSelect=element('project-1'),payrollSelect=element('payroll-1'),purposeInput=element('Synthetic payroll processing'),reviewButton=element(),statusElement=element();
  const options={workspace,projectSelect,payrollSelect,purposeInput,reviewButton,statusElement,createCorrelationId:()=>`controls-correlation-${++ids}`};
  return {f,workspace,container,options,projectSelect,payrollSelect,purposeInput,reviewButton,statusElement,
    counts:()=>({requests,stops,ids}),sent,text:()=>JSON.stringify(container.children),reply:fn=>reply=fn,
    change:uid=>{auth.currentUser=uid?{uid}:null;observer(auth.currentUser);},error:()=>error(),mode:value=>mode=value,
    make:()=>createSensitivePayrollReviewControls(options)};
}
const response=(name='Synthetic',id='payroll-1')=>({status:'payroll-review-ready',record:{id,projectId:'project-1',workDate:'2026-11-04',documentData:{rows:[{workerName:name,ssnLast4:'0000',totalHours:'8'}]}}});
const snapshot=p=>({text:p.text(),hidden:p.container.hidden,status:p.statusElement.textContent,disabled:p.reviewButton.disabled});

test('construction is inert; explicit controls compose actual page client server audit and literal DOM',async()=>{
  const p=fixture();p.f.payroll.documentData.rows[0].workerName='<img src=synthetic>';
  const controls=p.make();assert.deepEqual(p.counts(),{requests:0,stops:0,ids:0});
  await p.reviewButton.fire('click');assert.equal(p.counts().requests,1);assert.equal(p.counts().ids,1);assert.equal(p.f.audits().length,1);
  assert.match(p.text(),/<img src=synthetic>/);assert.equal(p.statusElement.textContent,'Review request completed.');assert.equal(p.reviewButton.disabled,false);
  assert.deepEqual(p.sent[0],{payrollId:'payroll-1',purpose:'Synthetic payroll processing',correlationId:'controls-correlation-1'});controls.close();
});

test('failure permits explicit reselection without Auth notification and never copies errors or retries',async()=>{
  const p=fixture(),controls=p.make();p.reply(()=>{throw Error('PRIVATE provider token');});
  await p.reviewButton.fire('click');assert.equal(p.text(),'[]');assert.equal(p.reviewButton.disabled,false);assert.equal(p.statusElement.textContent,'Review unavailable.');assert.equal(p.counts().requests,1);
  p.reply(()=>response());await p.reviewButton.fire('click');assert.equal(p.counts().requests,2);assert.equal(p.counts().ids,2);assert.equal(p.container.hidden,false);controls.close();
});

test('blank or malformed controls clear displayed data and recover through explicit input without Auth notification',async()=>{
  for(const [field,value] of [['projectSelect',''],['payrollSelect','bad/selection'],['purposeInput',''],['purposeInput','short']]){
    const p=fixture(),controls=p.make();await p.reviewButton.fire('click');const prior=p[field].value;
    p[field].value=value;await p[field].fire('input');assert.equal(p.text(),'[]');assert.equal(p.container.hidden,true);
    await p.reviewButton.fire('click');assert.equal(p.counts().requests,1);assert.equal(p.counts().ids,1);
    p[field].value=prior;await p[field].fire('change');assert.equal(p.counts().requests,1);
    await p.reviewButton.fire('click');assert.equal(p.counts().requests,2);assert.equal(p.container.hidden,false);controls.close();
  }
});

test('duplicate pending clicks dispatch once and allocate one correlation ID',async()=>{
  const p=fixture(),waiting=deferred(),controls=p.make();p.reply(()=>waiting.promise);
  const old=p.reviewButton.fire('click');assert.equal(p.reviewButton.disabled,true);await p.reviewButton.fire('click');assert.deepEqual(p.counts(),{requests:1,stops:0,ids:1});
  waiting.resolve(response());await old;assert.equal(p.reviewButton.disabled,false);controls.close();
});

test('pending selection and purpose changes fence stale success and failure and preserve newer review',async()=>{
  for(const field of ['projectSelect','payrollSelect','purposeInput'])for(const fail of [false,true]){
    const p=fixture(),waiting=deferred(),controls=p.make();p.reply(()=>waiting.promise);const old=p.reviewButton.fire('click');
    const prior=p[field].value;p[field].value=field==='purposeInput'?'Another synthetic purpose':'';await p[field].fire('input');
    assert.equal(p.text(),'[]');assert.equal(p.reviewButton.disabled,false);assert.equal(p.counts().requests,1);
    p[field].value=prior;await p[field].fire('change');p.reply(()=>response('NEW VIEW'));await p.reviewButton.fire('click');
    const before=snapshot(p);fail?waiting.reject(Error('PRIVATE old')):waiting.resolve(response('OLD VIEW'));
    await old;assert.deepEqual(snapshot(p),before);assert.match(p.text(),/NEW VIEW/);assert.equal(p.counts().requests,2);controls.close();
  }
});

test('pending account changes error signout and activation disable cannot expose old content',async()=>{
  for(const transition of ['switch','ABA','signout','error','disabled']){
    const p=fixture(),waiting=deferred(),controls=p.make();p.reply(()=>waiting.promise);const old=p.reviewButton.fire('click');
    if(transition==='switch')p.change('reviewer-B');if(transition==='ABA'){p.change('reviewer-B');p.change(p.f.uid);}
    if(transition==='signout')p.change(null);if(transition==='error')p.error();if(transition==='disabled')p.mode('disabled');
    waiting.resolve(response('OLD PRIVATE'));await old;assert.equal(p.text(),'[]');assert.equal(p.statusElement.textContent,'Review unavailable.');assert.equal(p.reviewButton.disabled,false);assert.equal(p.counts().requests,1);controls.close();
  }
});

test('account B explicit review survives account A old success and failure',async()=>{
  for(const fail of [false,true]){
    const p=fixture(),waiting=deferred(),controls=p.make();p.reply(()=>waiting.promise);const old=p.reviewButton.fire('click');
    p.change('reviewer-B');await p.purposeInput.fire('input');p.reply(()=>response('ACCOUNT B'));await p.reviewButton.fire('click');
    const before=snapshot(p);fail?waiting.reject(Error('PRIVATE A')):waiting.resolve(response('ACCOUNT A'));await old;
    assert.deepEqual(snapshot(p),before);assert.match(p.text(),/ACCOUNT B/);controls.close();
  }
});

test('close removes listeners closes workspace once and late or detached controls cannot dispatch',async()=>{
  for(const detach of [false,true]){
    const p=fixture(),waiting=deferred(),controls=p.make();p.reply(()=>waiting.promise);const old=p.reviewButton.fire('click');
    if(detach){p.reviewButton.isConnected=false;await p.reviewButton.fire('click');}else controls.close();
    controls.close();waiting.resolve(response('LATE'));await old;await p.reviewButton.fire('click');
    assert.deepEqual(p.counts(),{requests:1,stops:1,ids:1});assert.equal(p.text(),'[]');assert.equal(p.reviewButton.disabled,true);
    for(const key of ['projectSelect','payrollSelect','purposeInput','reviewButton'])assert.equal(p[key].count(),0);
  }
  const p=fixture();p.projectSelect.isConnected=false;const controls=p.make();await p.reviewButton.fire('click');assert.equal(p.counts().requests,0);assert.equal(p.counts().stops,1);controls.close();
});

test('correlation producer failure and synchronous input reentry cannot dispatch or overwrite newer controls',async()=>{
  for(const failure of ['throw','invalid','change','close']){
    const p=fixture();let controls;
    p.options.createCorrelationId=()=>{if(failure==='throw')throw Error('PRIVATE producer');if(failure==='invalid')return 'bad';if(failure==='change'){p.purposeInput.value='Changed synthetic purpose';p.purposeInput.fire('input');}if(failure==='close')controls.close();return 'synthetic-correlation-1';};
    controls=p.make();await p.reviewButton.fire('click');assert.equal(p.counts().requests,0);assert.equal(p.text(),'[]');assert.doesNotMatch(p.statusElement.textContent,/PRIVATE/);controls.close();
  }
});

test('synchronous status callbacks preserve a newer explicit request and close fences dispatch',async()=>{
  for(const transition of ['newer','close']){
    const p=fixture(),controls=p.make(),waiting=deferred();p.reply(()=>waiting.promise);
    let text=p.statusElement.textContent,fired=false,newer;
    Object.defineProperty(p.statusElement,'textContent',{get:()=>text,set:value=>{text=value;
      if(value==='Review in progress.'&&!fired){fired=true;
        if(transition==='close')controls.close();
        else {p.purposeInput.value='New synthetic purpose';p.purposeInput.fire('input');newer=p.reviewButton.fire('click');}
      }
    }});
    await p.reviewButton.fire('click');assert.equal(fired,true);
    if(transition==='newer'){
      assert.equal(p.counts().requests,1);assert.equal(p.reviewButton.disabled,true);assert.equal(p.statusElement.textContent,'Review in progress.');
      waiting.resolve(response('NEW VIEW'));await newer;assert.match(p.text(),/NEW VIEW/);assert.equal(p.reviewButton.disabled,false);
    }else {assert.equal(p.counts().requests,0);assert.equal(p.reviewButton.disabled,true);assert.equal(p.text(),'[]');}
    controls.close();
  }
});

test('a control detached while awaiting a reply closes on settlement and cannot retain private display',async()=>{
  const p=fixture(),controls=p.make(),waiting=deferred();p.reply(()=>waiting.promise);const pending=p.reviewButton.fire('click');
  p.purposeInput.isConnected=false;waiting.resolve(response('PRIVATE'));await pending;
  assert.equal(p.text(),'[]');assert.equal(p.container.hidden,true);assert.equal(p.counts().stops,1);await p.reviewButton.fire('click');assert.equal(p.counts().requests,1);controls.close();
});
