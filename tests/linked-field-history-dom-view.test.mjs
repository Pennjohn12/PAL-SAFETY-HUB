// Minimal DOM-port model only, not an actual browser/rendering engine.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const source=fs.readFileSync(new URL('../assets/js/linked-field-history-dom-view.js',import.meta.url),'utf8');
const create=new Function(source.replace('export function','function')+';return createLinkedFieldHistoryDomView;')();
function dom(){
  class Node{constructor(tag,doc){this.tag=tag;this.ownerDocument=doc;this.nodeType=1;this.children=[];this.textContent='';}
    append(...nodes){this.children.push(...nodes);}
    replaceChildren(...nodes){this.children=nodes.flatMap(n=>n.tag==='#fragment'?n.children:[n]);}}
  const document={createElement:tag=>new Node(tag,document),createDocumentFragment:()=>new Node('#fragment',document)};
  const root=new Node('section',document),all=()=>{const result=[];function visit(node){result.push(node);for(const child of node.children)visit(child);}visit(root);return result;};
  return {root,all};
}
const id='s_'+'1'.repeat(64),record=()=>Object.freeze({id,formKey:'incident-report',status:'needs-review',
  documentData:Object.freeze({incident_description:'<img src=x onerror=private()>',notes:'Synthetic & confidential'}),
  createdAt:Object.freeze({seconds:100,nanoseconds:123})});
test('detail render ownership survives reentry and stale errors at clear, construction and final replacement',()=>{
  for(const stage of ['clear','construction','commit'])for(const throws of [false,true]){
    const f=dom();let view,fired=false;
    const newer=Object.freeze({...record(),documentData:Object.freeze({notes:'Newer private view'})});
    const enter=()=>{if(fired)return;fired=true;view.render(newer);if(throws)throw Error('private');};
    const replace=f.root.replaceChildren.bind(f.root);
    f.root.replaceChildren=(...nodes)=>{replace(...nodes);if(stage==='clear'&&!nodes.length||stage==='commit'&&nodes.length)enter();};
    const element=f.root.ownerDocument.createElement;
    f.root.ownerDocument.createElement=tag=>{if(stage==='construction')enter();return element(tag);};
    view=create(f.root);
    assert.throws(()=>view.render(record()),/^Error: FIELD_HISTORY_DISPLAY_UNAVAILABLE$/);
    assert.ok(f.all().some(n=>n.textContent==='Newer private view'),stage);
    assert.ok(!f.all().some(n=>n.textContent==='Synthetic & confidential'),stage);
  }
});
test('explicit clear during detail construction prevents old private content reappearing',()=>{
  const f=dom();let view,fired=false;const element=f.root.ownerDocument.createElement;
  f.root.ownerDocument.createElement=tag=>{if(!fired){fired=true;view.clear();}return element(tag);};
  view=create(f.root);assert.throws(()=>view.render(record()),/^Error: FIELD_HISTORY_DISPLAY_UNAVAILABLE$/);
  assert.equal(f.root.children.length,0);
});
test('actual controller/detail composition rejects reset and identity changes during DOM callbacks',async()=>{
  const controllerSource=fs.readFileSync(new URL('../assets/js/linked-field-history-controller.js',import.meta.url),'utf8');
  const make=new Function(controllerSource.replace('export function','function')+';return createLinkedFieldHistoryController;')();
  for(const stage of ['construction','commit'])for(const action of ['reset','signout','account','project']){
    const f=dom();let api,fired=false,current={actorUid:'actor-1',projectId:'project-1'};
    const change=()=>{if(fired)return;fired=true;
      if(action==='reset')api.reset();else if(action==='signout')current=null;
      else current={...current,[action==='account'?'actorUid':'projectId']:'other'};};
    const replace=f.root.replaceChildren.bind(f.root);
    f.root.replaceChildren=(...nodes)=>{replace(...nodes);if(stage==='commit'&&nodes.length)change();};
    const element=f.root.ownerDocument.createElement;
    f.root.ownerDocument.createElement=tag=>{if(stage==='construction')change();return element(tag);};
    const view=create(f.root);
    api=make({readRecord:async()=>record(),getContext:()=>current,render:view.render,clear:view.clear});
    assert.notEqual((await api.load(id)).status,'loaded',stage+'/'+action);
    assert.equal(f.root.children.length,0,stage+'/'+action);
  }
});
test('frozen authorized projection renders only literal text in a bounded read-only DOM tree and clears fully',()=>{
  const f=dom(),view=create(f.root);view.render(record());
  assert.deepEqual(f.all().map(n=>n.tag),['section','h2','p','p','dl','dt','dd','dt','dd']);
  assert.ok(f.all().some(n=>n.textContent==='<img src=x onerror=private()>'));
  assert.equal(f.all().filter(n=>['img','script','button','a','input','form'].includes(n.tag)).length,0);
  assert.equal(f.root.children[1].textContent,'Needs review');view.clear();assert.equal(f.root.children.length,0);
});
test('invalid mutable views or failed DOM operations throw fixed errors and do not preserve previously rendered content',()=>{
  const f=dom(),view=create(f.root);view.render(record());
  assert.throws(()=>view.render({...record()}),/^Error: FIELD_HISTORY_DISPLAY_UNAVAILABLE$/);assert.equal(f.root.children.length,0);
  f.root.ownerDocument.createElement=()=>{throw Error('private incident/path');};
  assert.throws(()=>view.render(record()),/^Error: FIELD_HISTORY_DISPLAY_UNAVAILABLE$/);assert.equal(f.root.children.length,0);
  assert.throws(()=>create({}),/^Error: FIELD_HISTORY_DISPLAY_UNAVAILABLE$/);
});
test('actual browser composition and text renderer clear the DOM after callable denial, without fallback or persistence',async()=>{
  const controller=fs.readFileSync(new URL('../assets/js/linked-field-history-controller.js',import.meta.url),'utf8');
  const composition=fs.readFileSync(new URL('../assets/js/linked-field-history-browser-composition.js',import.meta.url),'utf8');
  const make=new Function(controller.replace('export function','function')+'\n'+composition.replace(/^import[^\n]*\n/,'').replace('export function','function')+
    ';return createLinkedFieldHistoryBrowserComposition;')();
  const f=dom(),view=create(f.root);let allowed=true,calls=0;
  const api=make({callables:{getLinkedEmployeeFieldRecordV1:async()=>{calls++;if(!allowed)throw Error('private');return {data:record()};},
    changeIncidentReviewerV1:()=>{throw Error('must not run');}},getContext:()=>({actorUid:'actor-1',projectId:'project-1'}),
    render:view.render,clear:view.clear,readActivationMode:()=> 'enabled'});
  assert.equal((await api.load(id)).status,'loaded');assert.ok(f.root.children.length>0);
  allowed=false;assert.equal((await api.load(id)).status,'denied');assert.equal(f.root.children.length,0);assert.equal(calls,2);
  assert.doesNotMatch(source,/innerHTML|insertAdjacentHTML|DOMParser|localStorage|sessionStorage|fetch\(|https?:|console\./);
});
