// DOM-port model, not a real browser or end-to-end page test.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const source=fs.readFileSync(new URL('../assets/js/linked-field-history-catalog-dom-view.js',import.meta.url),'utf8');
const create=new Function(source.replace('export function','function')+';return createLinkedFieldHistoryCatalogDomView;')();
const id='s_'+'1'.repeat(64),after='s_'+'2'.repeat(64);
const descriptor=()=>Object.freeze({id,formKey:'incident-report',status:'needs-review',createdAt:Object.freeze({seconds:100,nanoseconds:0})});
const page=(items=[descriptor()],nextAfter=null)=>Object.freeze({scope:'mine',items:Object.freeze(items),nextAfter});
function dom(){
  class Node{constructor(tag,doc){this.tag=tag;this.ownerDocument=doc;this.nodeType=1;this.children=[];this.textContent='';this.handlers={};}
    set innerHTML(_value){throw Error('HTML parsing forbidden');}
    append(...nodes){this.children.push(...nodes);}
    replaceChildren(...nodes){this.children=nodes.flatMap(n=>n.tag==='#fragment'?n.children:[n]);}
    addEventListener(name,callback){this.handlers[name]=callback;}
    click(){this.handlers.click?.();}}
  const document={createElement:tag=>new Node(tag,document),createDocumentFragment:()=>new Node('#fragment',document)};
  const root=new Node('section',document),all=()=>{const nodes=[];function visit(n){nodes.push(n);n.children.forEach(visit);}visit(root);return nodes;};
  return {root,all};
}
test('authorized frozen metadata renders literal labels and only explicit user clicks request detail or the next page',()=>{
  const f=dom(),selected=[],next=[],view=create({root:f.root,onSelect:id=>selected.push(id),onNext:r=>next.push(r)});
  view.render(page([descriptor()],after));assert.equal(selected.length,0);assert.equal(next.length,0);
  const buttons=f.all().filter(n=>n.tag==='button');assert.deepEqual(buttons.map(n=>n.textContent),['Incident report','More records']);
  assert.ok(buttons.every(n=>n.type==='button'));buttons[0].click();buttons[1].click();
  assert.deepEqual(selected,[id]);assert.deepEqual(next,[{scope:'mine',after}]);assert.ok(Object.isFrozen(next[0]));
  assert.ok(f.all().some(n=>n.textContent==='Needs review'));assert.equal(f.all().filter(n=>['a','img','script','input','form'].includes(n.tag)).length,0);
  assert.doesNotMatch(source,/innerHTML|insertAdjacentHTML|DOMParser|localStorage|sessionStorage|fetch\(|https?:|console\./);
});
test('reset and new render invalidate detached buttons, and mutable/invalid data cannot preserve a previous list',()=>{
  const f=dom(),calls=[],view=create({root:f.root,onSelect:id=>calls.push(id),onNext:()=>{}});
  view.render(page());const first=f.all().find(n=>n.tag==='button');view.render(page([]));first.click();assert.equal(calls.length,0);
  assert.ok(f.all().some(n=>n.textContent==='No records in this view.'));view.render(page());
  const second=f.all().find(n=>n.tag==='button');view.clear();second.click();assert.equal(calls.length,0);assert.equal(f.root.children.length,0);
  for(const value of [{...page()},page([Object.freeze({...descriptor(),formKey:'<img src=x onerror=private()>'})]),page([descriptor()],'../private')]){
    assert.throws(()=>view.render(value),/^Error: FIELD_HISTORY_CATALOG_DISPLAY_UNAVAILABLE$/);assert.equal(f.root.children.length,0);
  }
});
test('provider callback and DOM failures stay fixed without retry or leaking raw text',async()=>{
  const f=dom(),view=create({root:f.root,onSelect:()=>{throw Error('private token/path');},onNext:()=>Promise.reject(Error('private'))});
  view.render(page([descriptor()],after));for(const b of f.all().filter(n=>n.tag==='button'))assert.doesNotThrow(()=>b.click());
  await Promise.resolve();f.root.ownerDocument.createElement=()=>{throw Error('private DOM/path');};
  assert.throws(()=>view.render(page()),/^Error: FIELD_HISTORY_CATALOG_DISPLAY_UNAVAILABLE$/);assert.equal(f.root.children.length,0);
  assert.throws(()=>create({root:{},onSelect:()=>{},onNext:()=>{}}),/^Error: FIELD_HISTORY_CATALOG_DISPLAY_UNAVAILABLE$/);
});

test('reentrant initial clear cannot let an older render adopt or erase the newer generation',()=>{
  for(const throwAfterReentry of [false,true]){
    const f=dom(),calls=[],replace=f.root.replaceChildren.bind(f.root);let armed=false,view;
    const fresh=page([Object.freeze({...descriptor(),id:after,formKey:'harness-checklist',status:'completed'})]);
    f.root.replaceChildren=(...nodes)=>{
      replace(...nodes);
      if(armed&&nodes.length===0){armed=false;view.render(fresh);if(throwAfterReentry)throw Error('private DOM callback');}
    };
    view=create({root:f.root,onSelect:id=>calls.push(id),onNext:()=>{}});armed=true;
    let error;try{view.render(page());}catch(e){error=e;}
    const buttons=f.all().filter(n=>n.tag==='button');assert.deepEqual(buttons.map(n=>n.textContent),['Harness checklist']);
    assert.equal(error?.message,'FIELD_HISTORY_CATALOG_DISPLAY_UNAVAILABLE');buttons[0].click();assert.deepEqual(calls,[after]);
    view.clear();buttons[0].click();assert.deepEqual(calls,[after]);assert.equal(f.root.children.length,0);
  }
});

test('reentrant rendering failure clears only the view owned by the failing render, not a newer list or its buttons',()=>{
  for(const trigger of ['create','commit'])for(const throwAfterReentry of [false,true]){
    const f=dom(),calls=[],createElement=f.root.ownerDocument.createElement,replace=f.root.replaceChildren.bind(f.root);let armed=false,view;
    const fresh=page([Object.freeze({...descriptor(),id:after,formKey:'harness-checklist',status:'completed'})]);
    const reenter=()=>{armed=false;view.render(fresh);if(throwAfterReentry)throw Error('private DOM path/token');};
    f.root.ownerDocument.createElement=tag=>{
      const node=createElement(tag);
      if(armed&&trigger==='create')reenter();
      return node;
    };
    f.root.replaceChildren=(...nodes)=>{replace(...nodes);if(armed&&trigger==='commit'&&nodes.length)reenter();};
    view=create({root:f.root,onSelect:id=>calls.push(id),onNext:()=>{}});armed=true;
    let error;try{view.render(page());}catch(e){error=e;}
    const buttons=f.all().filter(n=>n.tag==='button');assert.deepEqual(buttons.map(n=>n.textContent),['Harness checklist']);
    assert.equal(error?.message,'FIELD_HISTORY_CATALOG_DISPLAY_UNAVAILABLE');buttons[0].click();assert.deepEqual(calls,[after]);
    assert.ok(f.all().some(n=>n.textContent==='Completed'));
  }
});
