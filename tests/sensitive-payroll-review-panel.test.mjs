import test from 'node:test';
import assert from 'node:assert/strict';
import {createSensitivePayrollReviewPanel} from '../assets/js/security/sensitive-payroll-review-panel.js';
import {payrollReviewFixture} from './helpers/sensitive-payroll-review-fixture.mjs';
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};

// Synthetic DOM event/connection model only, not browser accessibility acceptance.
function dom(){
  class Element {
    constructor(tag){this.tag=tag;this.children=[];this.attributes={};this.parent=null;this.hidden=false;this.disabled=false;this.value='';this.text='';this.listeners=new Map();}
    get isConnected(){return this===host?host.connected:this.parent?.isConnected===true;}
    set textContent(value){this.text=value;this.replaceChildren();}
    get textContent(){return this.text+this.children.map(c=>c.textContent).join('');}
    appendChild(node){this.children.push(node);node.parent=this;return node;}
    replaceChildren(...nodes){for(const node of this.children)node.parent=null;this.children=[];for(const node of nodes)this.appendChild(node);}
    setAttribute(key,value){this.attributes[key]=value;}
    addEventListener(event,fn){if(!this.listeners.has(event))this.listeners.set(event,new Set());this.listeners.get(event).add(fn);}
    removeEventListener(event,fn){this.listeners.get(event)?.delete(fn);}
    fire(event){return Promise.all([...this.listeners.get(event)||[]].map(fn=>fn({preventDefault(){}})));}
  }
  const host=new Element('main');host.connected=true;
  const document={createElement:tag=>new Element(tag)};
  const sentinel=document.createElement('aside');sentinel.textContent='Unrelated host content';host.appendChild(sentinel);
  return {host,document,sentinel};
}
const all=node=>[node,...node.children.flatMap(all)];
function fixture(){
  const f=payrollReviewFixture(),d=dom(),app={options:{projectId:'pal-safety-hub-staging'}},auth={app,currentUser:{uid:f.uid}};
  let observe,authError,requests=0,stops=0,ids=0,providers=0,mode='enabled',reply=data=>f.make().readPayroll({auth:structuredClone(f.auth),data});
  const options={...d,app,auth,onIdTokenChanged:(_,next,error)=>{observe=next;authError=error;next(auth.currentUser);return()=>stops++;},
    getFunctions:()=>{providers++;return {};},httpsCallable:()=>async data=>{requests++;return {data:await reply(data)};},readActivationMode:()=>mode,createCorrelationId:()=>`panel-correlation-${++ids}`};
  delete options.sentinel;
  const nodes=()=>{
    const root=d.host.children.find(n=>n.tag==='section'),tree=all(root);
    const input=label=>tree.find(n=>n.tag==='label'&&n.children[0].textContent===label).children[1];
    return {root,project:input('Project ID'),payroll:input('Payroll ID'),purpose:input('Purpose of review'),button:tree.find(n=>n.tag==='button'),status:tree.find(n=>n.attributes.role==='status'),private:tree.find(n=>n.attributes.role==='region')};
  };
  return {...d,f,options,auth,nodes,make:()=>createSensitivePayrollReviewPanel(options),reply:fn=>reply=fn,
    counts:()=>({requests,stops,ids,providers}),change:uid=>{auth.currentUser=uid?{uid}:null;observe(auth.currentUser);},authError:()=>authError(),mode:value=>mode=value};
}
async function fill(p){const n=p.nodes();n.project.value='project-1';await n.project.fire('input');n.payroll.value='payroll-1';await n.payroll.fire('change');n.purpose.value='Synthetic payroll processing';await n.purpose.fire('input');return n;}
const response=name=>({status:'payroll-review-ready',record:{id:'payroll-1',projectId:'project-1',workDate:'2026-11-04',documentData:{rows:[{workerName:name,ssnLast4:'0000',totalHours:'8'}]}}});
const snapshot=n=>({text:n.private.textContent,hidden:n.private.hidden,status:n.status.textContent,disabled:n.button.disabled});

test('panel builds labelled blank inputs and fixed status without a catalog request or host replacement',async()=>{
  const p=fixture(),panel=p.make(),n=p.nodes();
  assert.equal(p.host.children[0],p.sentinel);assert.equal(n.root.attributes['aria-label'],'Protected payroll review');
  for(const field of [n.project,n.payroll,n.purpose]){assert.equal(field.parent.tag,'label');assert.equal(field.value,'');assert.equal(field.required,true);assert.equal(field.attributes.autocomplete,'off');}
  assert.equal(n.project.type,'text');assert.equal(n.payroll.type,'text');assert.equal(n.purpose.tag,'textarea');assert.equal(n.purpose.maxLength,240);assert.equal(n.purpose.minLength,8);
  assert.equal(n.button.type,'button');assert.equal(n.button.textContent,'Review');assert.equal(n.status.attributes['aria-live'],'polite');assert.equal(n.status.attributes['aria-atomic'],'true');assert.equal(n.private.hidden,true);
  assert.deepEqual(p.counts(),{requests:0,stops:0,ids:0,providers:0});await n.button.fire('click');assert.equal(p.counts().requests,0);panel.close();
});

test('explicit panel review uses actual page controls client server audit and literal private rendering',async()=>{
  const p=fixture();p.f.payroll.documentData.rows[0].workerName='<script>SYNTHETIC</script>';const panel=p.make(),n=await fill(p);
  assert.equal(p.counts().requests,0);await n.button.fire('click');assert.equal(p.counts().requests,1);assert.equal(p.counts().ids,1);assert.equal(p.f.audits().length,1);
  assert.match(n.private.textContent,/<script>SYNTHETIC<\/script>/);assert.equal(n.private.hidden,false);assert.equal(n.status.textContent,'Review request completed.');
  assert.equal(all(n.private).some(node=>node.tag==='script'),false);for(const node of all(n.root))assert.doesNotMatch(JSON.stringify(node.attributes),/SYNTHETIC|0000/);
  panel.close();assert.equal(n.private.textContent,'');assert.equal(n.root.hidden,true);assert.equal(p.sentinel.textContent,'Unrelated host content');
});

test('purpose and incomplete selection changes clear display and permit explicit reselection without Auth',async()=>{
  for(const field of ['purpose','project','payroll']){
    const p=fixture(),panel=p.make(),n=await fill(p);await n.button.fire('click');const value=n[field].value;
    n[field].value='';await n[field].fire('input');assert.equal(n.private.textContent,'');assert.equal(n.private.hidden,true);
    await n.button.fire('click');assert.equal(p.counts().requests,1);
    n[field].value=value;await n[field].fire('change');assert.equal(p.counts().requests,1);await n.button.fire('click');assert.equal(p.counts().requests,2);assert.equal(n.private.hidden,false);panel.close();
  }
});

test('failed panel review contains provider errors and supports explicit reselection without retry',async()=>{
  const p=fixture(),panel=p.make(),n=await fill(p);p.reply(()=>{throw Error('PRIVATE credential provider error');});
  await n.button.fire('click');assert.equal(n.private.textContent,'');assert.equal(n.button.disabled,false);assert.equal(n.status.textContent,'Review unavailable.');assert.doesNotMatch(n.root.textContent,/PRIVATE|credential/);
  await Promise.resolve();assert.equal(p.counts().requests,1);p.reply(()=>response('NEW'));await n.button.fire('click');assert.match(n.private.textContent,/NEW/);assert.equal(p.counts().requests,2);panel.close();
});

test('duplicate panel clicks dispatch once while a changed purpose permits a newer review preserved against stale replies',async()=>{
  for(const fail of [false,true]){
    const p=fixture(),panel=p.make(),n=await fill(p),old=deferred();p.reply(()=>old.promise);const pending=n.button.fire('click');
    await n.button.fire('click');assert.equal(n.button.disabled,true);assert.equal(p.counts().requests,1);assert.equal(p.counts().ids,1);
    n.purpose.value='New synthetic purpose';await n.purpose.fire('input');assert.equal(n.button.disabled,false);p.reply(()=>response('NEW VIEW'));await n.button.fire('click');
    const before=snapshot(n);fail?old.reject(Error('PRIVATE old response')):old.resolve(response('OLD VIEW'));await pending;assert.deepEqual(snapshot(n),before);assert.match(n.private.textContent,/NEW VIEW/);assert.equal(p.counts().requests,2);panel.close();
  }
});

test('signout clears panel immediately and B explicit failure cannot restore A',async()=>{
  const p=fixture(),panel=p.make(),n=await fill(p);p.reply(()=>response('ACCOUNT A'));await n.button.fire('click');
  p.change(null);assert.equal(n.private.textContent,'');assert.equal(n.private.hidden,true);p.change('reviewer-B');assert.equal(p.counts().requests,1);
  p.reply(()=>{throw Error('PRIVATE B');});await n.button.fire('click');assert.equal(n.private.textContent,'');assert.equal(n.status.textContent,'Review unavailable.');assert.equal(p.counts().requests,2);panel.close();
});

test('account transitions and observer errors fence pending panel replies',async()=>{
  for(const transition of ['switch','ABA','error']){
    const p=fixture(),panel=p.make(),n=await fill(p),old=deferred();p.reply(()=>old.promise);const pending=n.button.fire('click');
    if(transition==='error')p.authError();else {p.change('reviewer-B');if(transition==='ABA')p.change(p.f.uid);}
    old.resolve(response('OLD PRIVATE'));await pending;assert.equal(n.private.textContent,'');assert.equal(n.status.textContent,'Review unavailable.');assert.equal(n.button.disabled,false);panel.close();
  }
});

test('B new explicit panel view survives A stale success and failure',async()=>{
  for(const fail of [false,true]){
    const p=fixture(),panel=p.make(),n=await fill(p),old=deferred();p.reply(()=>old.promise);const pending=n.button.fire('click');
    p.change('reviewer-B');n.purpose.value='Review by synthetic B';await n.purpose.fire('input');p.reply(()=>response('ACCOUNT B'));await n.button.fire('click');
    const before=snapshot(n);fail?old.reject(Error('PRIVATE A')):old.resolve(response('ACCOUNT A'));await pending;assert.deepEqual(snapshot(n),before);assert.match(n.private.textContent,/ACCOUNT B/);panel.close();
  }
});

test('panel close disposes listeners and pending work once and preserves unrelated host content',async()=>{
  const p=fixture(),panel=p.make(),n=await fill(p),old=deferred();p.reply(()=>old.promise);const pending=n.button.fire('click');
  panel.close();panel.close();assert.equal(n.root.hidden,true);assert.equal(n.button.disabled,true);assert.equal(p.counts().stops,1);
  for(const node of all(n.root))for(const listeners of node.listeners.values())assert.equal(listeners.size,0);
  old.resolve(response('LATE'));await pending;await n.button.fire('click');assert.equal(n.private.textContent,'');assert.equal(p.counts().requests,1);assert.equal(p.host.children[0],p.sentinel);
});

test('detachment prevents dispatch and a pending settlement clears the detached panel',async()=>{
  for(const pendingFirst of [false,true]){
    const p=fixture(),panel=p.make(),n=await fill(p),old=deferred();p.reply(()=>old.promise);let pending;
    if(pendingFirst)pending=n.button.fire('click');p.host.connected=false;
    if(pendingFirst){old.resolve(response('LATE'));await pending;}else await n.button.fire('click');
    assert.equal(n.private.textContent,'');assert.equal(n.button.disabled,true);assert.equal(p.counts().requests,pendingFirst?1:0);assert.equal(p.counts().stops,1);panel.close();
  }
});

test('setup failures contain errors close subscriptions and preserve host children',()=>{
  for(const failure of ['wrong-app','disabled','mount','listener']){
    const p=fixture();
    if(failure==='wrong-app')p.options.app.options.projectId='pal-safety-hub';if(failure==='disabled')p.mode('disabled');
    if(failure==='mount'){const append=p.host.appendChild.bind(p.host);p.host.appendChild=node=>{append(node);throw Error('PRIVATE mount');};}
    if(failure==='listener'){const create=p.document.createElement;p.document.createElement=tag=>{const node=create(tag);if(tag==='button'){const add=node.addEventListener.bind(node);node.addEventListener=(...args)=>{add(...args);throw Error('PRIVATE listener');};}return node;};}
    assert.throws(()=>p.make(),/^Error: PAYROLL_REVIEW_UNAVAILABLE$/);assert.equal(p.counts().requests,0);assert.equal(p.counts().stops,['mount','listener'].includes(failure)?1:0);assert.equal(p.host.children[0],p.sentinel);
    for(const root of p.host.children.filter(node=>node.tag==='section')){assert.equal(root.hidden,true);assert.doesNotMatch(root.textContent,/PRIVATE/);for(const node of all(root))for(const listeners of node.listeners.values())assert.equal(listeners.size,0);}
  }
});

test('synchronous panel disposal during private render cannot restore contents or completed status',async()=>{
  const p=fixture(),panel=p.make(),n=await fill(p);p.reply(()=>response('PRIVATE LATE'));
  const create=p.document.createElement;let disposed=false;
  p.document.createElement=tag=>{const node=create(tag);if(!disposed){disposed=true;panel.close();}return node;};
  await n.button.fire('click');assert.equal(disposed,true);assert.equal(n.root.hidden,true);assert.equal(n.private.textContent,'');assert.equal(n.private.hidden,true);assert.equal(n.button.disabled,true);
  assert.equal(n.status.textContent,'Review unavailable.');assert.equal(p.counts().stops,1);assert.equal(p.counts().requests,1);panel.close();
});
