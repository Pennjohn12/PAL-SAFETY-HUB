import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync(new URL('../assets/js/linked-field-history-controller.js',import.meta.url),'utf8');
function setup(){
  const ctx=vm.createContext({TextEncoder});vm.runInContext(source.replace('export function','function'),ctx,{timeout:200});
  // Run model objects/functions in the same realm as exact DOM/JSON checks.
  vm.runInContext(`current={actorUid:'auth-1',projectId:'project-1'};pending=[];shown=[];clears=0;
    controller=createLinkedFieldHistoryController({getContext:()=>({...current}),
      readRecord:request=>new Promise((resolve,reject)=>pending.push({request,resolve,reject})),
      render:value=>shown.push(value),clear:()=>{clears++;shown.length=0;}});
    function record(id){return {id,formKey:'incident-report',documentData:{incident_description:'Synthetic'},status:'needs-review',createdAt:{seconds:100,nanoseconds:123456789}};}
    id='s_'+'1'.repeat(64);other='s_'+'2'.repeat(64);`,ctx,{timeout:200});return ctx;
}
test('reset during initial clear or context stops dispatch before the read port',async()=>{
  for(const stage of ['clear','context']){
    const c=setup();vm.runInContext(`fired=false;controller=createLinkedFieldHistoryController({
      clear:()=>{shown.length=0;if(!fired&&'${stage}'==='clear'){fired=true;controller.reset();}},
      getContext:()=>{if(!fired&&'${stage}'==='context'){fired=true;controller.reset();}return {...current};},
      render:value=>shown.push(value),readRecord:()=>{pending.push('stale');return record(id);}});`,c);
    assert.equal((await c.controller.load(c.id)).status,'ignored',stage);assert.equal(c.pending.length,0);
  }
});
test('reset, signout and account/project change during rendering cannot report loaded or retain private content',async()=>{
  for(const action of ['controller.reset();','current=null;','current.actorUid="other";','current.projectId="other";']){
    const c=setup();vm.runInContext(`controller=createLinkedFieldHistoryController({
      getContext:()=>current&&({...current}),clear:()=>{shown.length=0;},
      readRecord:async()=>record(id),render:value=>{shown.push(value);${action}}});`,c);
    assert.notEqual((await c.controller.load(c.id)).status,'loaded',action);assert.equal(c.shown.length,0,action);
  }
});
test('older rendering failure after nested selection cannot clear the newer request or its result',async()=>{
  for(const throws of [false,true]){
    const c=setup();vm.runInContext(`nested=null;controller=createLinkedFieldHistoryController({
      getContext:()=>({...current}),clear:()=>{shown.length=0;},
      readRecord:request=>new Promise(resolve=>pending.push({request,resolve})),
      render:value=>{if(value.id===id){nested=controller.load(other);${throws?'throw Error("private");':''}}
        else shown.push(value);}});`,c);
    const old=c.controller.load(c.id);c.pending[0].resolve(c.record(c.id));
    assert.equal((await old).status,'ignored');assert.equal(c.pending.length,2);
    c.pending[1].resolve(c.record(c.other));assert.equal((await c.nested).status,'loaded');
    assert.equal(c.shown.length,1);assert.equal(c.shown[0].id,c.other);
  }
});
test('controller sends only exact project/record selectors and copies bounded authorized view, no browser actor or grants',async()=>{
  const c=setup(),promise=c.controller.load(c.id),p=c.pending[0];
  assert.equal(p.request.projectId,'project-1');assert.equal(p.request.submissionId,c.id);assert.equal(Object.keys(p.request).length,2);
  assert.ok(Object.isFrozen(p.request));p.resolve(c.record(c.id));assert.equal((await promise).status,'loaded');
  assert.ok(Object.isFrozen(c.shown[0]));assert.ok(Object.isFrozen(c.shown[0].documentData));assert.equal(c.shown[0].createdAt.nanoseconds,123456789);
});
test('late response cannot display after account/project switch or explicit sign-out/reset',async()=>{
  for(const change of [c=>{c.current.actorUid='other';},c=>{c.current.projectId='other';},c=>c.controller.reset()]){
    const c=setup(),promise=c.controller.load(c.id);change(c);c.pending[0].resolve(c.record(c.id));
    assert.equal((await promise).status,'ignored');assert.equal(c.shown.length,0);
  }
});
test('out-of-order success/error cannot overwrite or clear the newer selected record',async()=>{
  for(const fail of [false,true]){
    const c=setup(),old=c.controller.load(c.id),next=c.controller.load(c.other);
    c.pending[1].resolve(c.record(c.other));assert.equal((await next).status,'loaded');
    if(fail)c.pending[0].reject(Error('private token/email'));else c.pending[0].resolve(c.record(c.id));
    assert.equal((await old).status,'ignored');assert.equal(c.shown.length,1);assert.equal(c.shown[0].id,c.other);
  }
});

test('reset or account change during provider-view validation or final context callback cannot display an obsolete incident',async()=>{
  for(const mode of ['view-reset','view-account','context-reset']){
    const c=setup();
    if(mode==='context-reset')vm.runInContext(`reads=0;
      controller=createLinkedFieldHistoryController({getContext:()=>{if(++reads===2)controller.reset();return {...current};},
        readRecord:request=>new Promise(resolve=>pending.push({request,resolve})),
        render:value=>shown.push(value),clear:()=>{clears++;shown.length=0;}});`,c);
    const promise=c.controller.load(c.id);
    if(mode==='context-reset')c.pending[0].resolve(c.record(c.id));
    else{
      vm.runInContext(`fired=false;r=new Proxy(record(id),{get(target,key,receiver){
        if(!fired&&key==='documentData'){fired=true;${mode==='view-reset'?'controller.reset();':"current.actorUid='other';"}}
        return Reflect.get(target,key,receiver);
      }});`,c);
      c.pending[0].resolve(c.r);
    }
    assert.equal((await promise).status,'ignored',mode);
    assert.equal(c.shown.length,0,mode);
  }
});
test('malformed provider views and arbitrary private errors deny without rendering or backend-text output',async()=>{
  for(const code of ['r.id=other','r.extra="private token"','r.documentData.actorUid={allowed:true}',
    'r.createdAt.nanoseconds=1000000000','r.status="approved"',
    'Object.defineProperty(r.documentData,"hidden",{get(){throw Error("private")},enumerable:true})']){
    const c=setup(),promise=c.controller.load(c.id);vm.runInContext('r=record(id);'+code,c);c.pending[0].resolve(c.r);
    assert.equal((await promise).status,'denied');assert.equal(c.shown.length,0);
  }
  const c=setup(),promise=c.controller.load(c.id);c.pending[0].reject(Error('secret path/token'));
  assert.deepEqual(JSON.parse(JSON.stringify(await promise)),{status:'denied'});assert.equal(c.shown.length,0);
  assert.doesNotMatch(source,/fetch\(|https?:|localStorage|sessionStorage|innerHTML|console\./);
  for(const file of ['../index.html','../projects.html'])assert.doesNotMatch(fs.readFileSync(new URL(file,import.meta.url),'utf8'),/linked-field-history-controller/);
});
