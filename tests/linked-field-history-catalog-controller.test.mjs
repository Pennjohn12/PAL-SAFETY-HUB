import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const source=fs.readFileSync(new URL('../assets/js/linked-field-history-catalog-controller.js',import.meta.url),'utf8');
const create=new Function(source.replace('export function','function')+';return createLinkedFieldHistoryCatalogController;')();
const sub=n=>'s_'+n.toString(16).padStart(64,'0');
const item=n=>({id:sub(n),formKey:'harness-checklist',status:'completed',createdAt:{seconds:100,nanoseconds:123}});
const page=(items=[item(1)],scope='mine',nextAfter=null)=>({data:{scope,items,nextAfter}});
function fixture(){let ctx={actorUid:'auth-1',projectId:'project-1'},mode='enabled';const shown=[],calls=[],pending=[];
  const options={listPage:request=>{calls.push(request);return new Promise((resolve,reject)=>pending.push({resolve,reject}));},getContext:()=>({...ctx}),
    render:v=>shown.push(v),clear:()=>{shown.length=0;},readActivationMode:()=>mode};
  return {options,api:create(options),shown,calls,pending,context:v=>{ctx=v;},mode:v=>{mode=v;}};
}
test('one page sends exact selector only and copies bounded metadata without payload/authority or automatic traversal',async()=>{
  const f=fixture(),p=f.api.load('mine');const response=page();f.pending[0].resolve(response);
  assert.deepEqual(await p,{status:'loaded'});assert.equal(f.calls.length,1);assert.deepEqual(f.calls[0],{projectId:'project-1',scope:'mine',after:null});
  assert.ok(Object.isFrozen(f.calls[0])&&Object.isFrozen(f.shown[0].items[0].createdAt));
  response.data.items[0].status='draft';assert.equal(f.shown[0].items[0].status,'completed');
  const q=f.api.load('mine');f.pending[1].resolve(page(Array.from({length:20},(_,i)=>item(i+1)),'mine',sub(20)));
  assert.equal((await q).status,'loaded');assert.equal(f.calls.length,2,'nextAfter never triggers an automatic call');
});
test('signout project change reset disabled mode and stale concurrent reply clear or ignore without clearing a newer page',async()=>{
  for(const change of [f=>f.context({actorUid:'other',projectId:'project-1'}),f=>f.context({actorUid:'auth-1',projectId:'other'}),
    f=>f.mode('disabled'),f=>f.api.reset()]){
    const f=fixture(),p=f.api.load('mine');change(f);f.pending[0].resolve(page());assert.notEqual((await p).status,'loaded');assert.equal(f.shown.length,0);
  }
  const f=fixture(),first=f.api.load('mine'),second=f.api.load('project-completed');f.pending[1].resolve(page([item(2)],'project-completed'));
  assert.equal((await second).status,'loaded');f.pending[0].reject(Error('private provider text'));
  assert.equal((await first).status,'ignored');assert.equal(f.shown[0].items[0].id,sub(2));
  f.mode('disabled');assert.equal((await f.api.load('mine')).status,'denied');assert.equal(f.calls.length,2);assert.equal(f.shown.length,0);
});
test('malformed extra accessor duplicate sparse unbounded state cursor or payload responses clear with fixed denial',async()=>{
  const values=[page([item(1),item(1)]),page([{...item(1),documentData:{secret:'no'}}]),page(Array.from({length:21},(_,i)=>item(i+1))),
    page([item(1)],'mine',sub(1)),page([{...item(1),formKey:'incident-report',status:'needs-review'}],'project-completed'),
    page([item(1)],'incident-review'),page([{...item(1),createdAt:{seconds:100,nanoseconds:-1}}]),{...page(),extra:'private'},page([,])];
  let getter=false;const accessor=item(1);Object.defineProperty(accessor,'status',{enumerable:true,get(){getter=true;return 'completed';}});values.push(page([accessor]));
  for(const response of values){const f=fixture(),p=f.api.load(response.data?.scope??'mine');f.pending[0].resolve(response);
    assert.deepEqual(await p,{status:'denied'});assert.equal(f.shown.length,0);assert.equal(f.calls.length,1);}
  assert.equal(getter,false);
  const f=fixture();for(const args of [['all'],['mine','../other'],['mine','1'.repeat(64)],['incident-review',sub(1)]])
    assert.equal((await f.api.load(...args)).status,'denied');assert.equal(f.calls.length,0);
});
test('provider-object reentrancy cannot resurrect a reset page or a changed account during final context inspection',async()=>{
  const f=fixture(),value=page();value.data.items[0]=new Proxy(item(1),{ownKeys:target=>{f.api.reset();return Reflect.ownKeys(target);}});
  const p=f.api.load('mine');f.pending[0].resolve(value);assert.equal((await p).status,'ignored');assert.equal(f.shown.length,0);
  const s=fixture();let calls=0,api;s.options.getContext=()=>{if(++calls===2)api.reset();return {actorUid:'auth-1',projectId:'project-1'};};
  api=create(s.options);const q=api.load('mine');s.pending[0].resolve(page());assert.equal((await q).status,'ignored');assert.equal(s.shown.length,0);
});
test('failed clear prevents backend access and render/provider errors never expose raw text or retry',async()=>{
  const f=fixture();f.options.clear=()=>{throw Error('private DOM');};const api=create(f.options);
  assert.equal((await api.load('mine')).status,'denied');assert.equal(f.calls.length,0);assert.equal(api.reset(),false);
  const s=fixture();s.options.render=()=>{throw Error('private DOM/path');};const other=create(s.options),p=other.load('mine');s.pending[0].resolve(page());
  assert.deepEqual(await p,{status:'denied'});assert.equal(s.calls.length,1);assert.equal(s.shown.length,0);
});
test('render-time reset context and mode changes cannot report loaded or clear a newer nested selection',async()=>{
  for(const change of ['reset','account','project','signout','mode']){
    const f=fixture();let api;
    f.options.render=value=>{f.shown.push(value);
      if(change==='reset')api.reset();else if(change==='mode')f.mode('disabled');else f.context(change==='signout'?null:
        {actorUid:change==='account'?'other':'auth-1',projectId:change==='project'?'other':'project-1'});};
    api=create(f.options);const pending=api.load('mine');f.pending[0].resolve(page());
    assert.notEqual((await pending).status,'loaded',change);assert.equal(f.shown.length,0,change);
  }
  const f=fixture();let api,nested;
  f.options.render=value=>{if(value.scope==='mine'){nested=api.load('project-completed');throw Error('private');}f.shown.push(value);};
  api=create(f.options);const old=api.load('mine');f.pending[0].resolve(page());
  assert.equal((await old).status,'ignored');f.pending[1].resolve(page([item(2)],'project-completed'));
  assert.equal((await nested).status,'loaded');assert.equal(f.shown[0].items[0].id,sub(2));
});
