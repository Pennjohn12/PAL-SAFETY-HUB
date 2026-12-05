import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {digest,repairPath,validateRepairManifest,createLayoutRepairController} from '../tools/package6-retained-layout-repair-model.mjs';
function fixture(){
  const root=path.resolve('C:/synthetic-only'),full=n=>path.resolve(root,n),data=Buffer.from('pinned-source');
  const body={root,files:[{path:'source.js',bytes:data.length,sha256:digest(data)},{path:'empty.js',bytes:0,sha256:digest(Buffer.alloc(0))}],links:[{path:'alias',target:'target'}]};
  const manifest={...body,manifestSha256:digest(JSON.stringify(body))},policy={root,pin:manifest.manifestSha256,files:2,links:1,empty:['empty.js']};
  const nodes=new Map([[root,{dir:true}],[full('target'),{dir:true}],[full('source.js'),{bytes:data}]]),events=[];
  const io={lstatSync(p){const n=nodes.get(p);if(!n)throw Object.assign(Error(),{code:'ENOENT'});return{isDirectory:()=>!!n.dir,isFile:()=>Buffer.isBuffer(n.bytes),isSymbolicLink:()=>!!n.link,size:n.bytes?.length,ino:1,mtimeMs:2,ctimeMs:3};},
    realpathSync:p=>nodes.get(p)?.link??p,readFileSync:p=>nodes.get(p).bytes,
    createEmptyExclusive(p){if(nodes.has(p))throw Error();nodes.set(p,{bytes:Buffer.alloc(0)});},createJunction(t,p){if(nodes.has(p))throw Error();nodes.set(p,{link:t});}};
  const make=(overrides={})=>createLayoutRepairController({plan:validateRepairManifest(manifest,policy),io,record:e=>events.push(e),...overrides});
  return{root,full,data,manifest,policy,nodes,events,io,make};
}
test('complete injected restore journals intents before creation and verifies exact bytes/links without SDK',()=>{
  const f=fixture(),c=f.make();assert.deepEqual(c.preflight(),{files:1,empty:1,links:1});assert.deepEqual(c.restore(),{empty:1,links:1});assert.equal(c.postflight(),true);
  assert.deepEqual(f.events.map(e=>e.kind),['PLAN','INTENT_FILE','OBSERVED_FILE','INTENT_LINK','OBSERVED_LINK']);assert.equal(c.state(),'VERIFIED');assert.throws(()=>c.restore());
});
test('manifest drift, wrong root, duplicate/escaping paths and nonempty reconstruction deny',()=>{
  const f=fixture();assert.throws(()=>validateRepairManifest({...f.manifest,root:'elsewhere'},f.policy));
  for(const n of ['../escape','/escape','a/../b','a\\b','C:/else','a//b','a:stream','a\0b'])assert.throws(()=>repairPath(f.root,n));
  assert.throws(()=>validateRepairManifest(f.manifest,{...f.policy,empty:['source.js']}));
  const body={root:f.root,files:[f.manifest.files[0],f.manifest.files[0]],links:f.manifest.links},pin=digest(JSON.stringify(body));
  assert.throws(()=>validateRepairManifest({...body,manifestSha256:pin},{...f.policy,pin,empty:[]}));
});
test('changed bytes, existing empty file, dangling alias, wrong target and inaccessible path stop before writes',()=>{
  for(const alter of [f=>f.nodes.set(f.full('source.js'),{bytes:Buffer.from('changed')}),f=>f.nodes.set(f.full('empty.js'),{bytes:Buffer.alloc(0)}),f=>f.nodes.set(f.full('alias'),{link:f.full('absent')}),f=>f.nodes.set(f.full('target'),{link:f.full('else')}),f=>{f.io.lstatSync=()=>{throw Object.assign(Error(),{code:'EACCES'});};}]){
    const f=fixture();alter(f);const c=f.make();assert.throws(()=>c.preflight());assert.throws(()=>c.restore());assert.equal(f.events.length,0);
  }
});
test('race, journal failure and failed create remain sticky without overwrite, resend or cleanup',()=>{
  for(const kind of ['race','journal','create']){const f=fixture(),c=f.make({record:e=>{f.events.push(e);if(e.kind==='INTENT_FILE'){if(kind==='journal')throw Error();if(kind==='race')f.nodes.set(f.full('empty.js'),{bytes:Buffer.from('foreign')});}}});
    c.preflight();if(kind==='create')f.io.createEmptyExclusive=()=>{throw Error();};assert.throws(()=>c.restore());assert.throws(()=>c.restore());assert.equal(f.nodes.has(f.full('alias')),false);assert.equal(f.events.some(e=>e.kind==='OBSERVED_FILE'),false);
  }
});
test('wrong link readback, late byte drift and deadline refuse successful qualification',()=>{
  const f=fixture(),c=f.make();c.preflight();f.io.createJunction=(t,p)=>f.nodes.set(p,{link:f.full('foreign')});assert.throws(()=>c.restore());assert.throws(()=>c.postflight());
  const g=fixture(),d=g.make();d.preflight();d.restore();g.nodes.set(g.full('source.js'),{bytes:Buffer.from('foreign')});assert.throws(()=>d.postflight());
  const h=fixture(),e=h.make({checkBudget:()=>{throw Error();}});assert.throws(()=>e.preflight());assert.equal(h.events.length,0);
});
test('same-length byte drift, changed file identity and caught callback reentry remain denials',()=>{
  const f=fixture();f.nodes.set(f.full('source.js'),{bytes:Buffer.from('pinned-sourcf')});assert.throws(()=>f.make().preflight());
  const g=fixture(),stat=g.io.lstatSync;let count=0;g.io.lstatSync=p=>{const s=stat(p);if(p===g.full('source.js'))s.ino=++count;return s;};assert.throws(()=>g.make().preflight());
  const h=fixture();let c;c=h.make({record:e=>{h.events.push(e);if(e.kind==='PLAN'){try{c.restore();}catch{}}}});c.preflight();assert.throws(()=>c.restore());assert.equal(h.nodes.has(h.full('empty.js')),false);assert.equal(h.nodes.has(h.full('alias')),false);
});
