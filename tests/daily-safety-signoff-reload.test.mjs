// Real local browser/services with injected storage, Auth and transport only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {completionCurrentFixture} from './helpers/daily-safety-completion-current-fixture.mjs';
const require=createRequire(import.meta.url);
function load(name){let source=fs.readFileSync(new URL('../assets/js/'+name,import.meta.url),'utf8');const keys=[],values=[];
  source=source.replace(/^import \{([^}]+)\} from '\.\/([^']+)';\r?\n/gm,(_l,n,file)=>{const d=load(file);for(const k of n.split(',').map(s=>s.trim())){keys.push(k);values.push(d[k]);}return '';});
  const names=[...source.matchAll(/export (?:function|const) (\w+)/g)].map(m=>m[1]);
  return new Function(...keys,source.replace(/export (function|const) /g,'$1 ')+';return {'+names.join(',')+'};')(...values);}
const {createDailySafetySignoffWorkspace:create}=load('daily-safety-signoff-workspace.js');
const {createDailySafetySignoffRecoveryStore:createStore}=load('daily-safety-signoff-recovery-store.js');

async function harness(){
  const f=completionCurrentFixture();await f.prepare();
  const {createDailySafetySignoffRecoveryCallableCandidate:createRoutes}=require('../functions/daily-safety-signoff-recovery-callable-candidate');
  const routes={...f.routes,...createRoutes(f.options)},saved=new Map(),calls=[],auth={currentUser:{uid:f.f.author}};
  const storage={getItem:k=>saved.get(k)??null,setItem:(k,v)=>saved.set(k,v)};
  let changed,display=null,intercept=null;
  const options={app:{options:{projectId:'pal-safety-hub-staging'}},auth,
    onAuthStateChanged:(_auth,fn)=>{changed=fn;fn(auth.currentUser);return ()=>{};},
    getFunctions:()=>({}),httpsCallable:(_functions,name)=>async data=>{calls.push({name,data});
      const value={data:await routes[name]({auth:f.f.auth(auth.currentUser.uid),data})};return intercept?intercept(name,value):value;},
    readActivationMode:()=> 'enabled',view:{clear:guard=>{if(!guard())return false;display=null;return true;},
      render:(value,guard)=>{if(!guard())return false;display=value;return true;}},recoveryStore:createStore({storage})};
  const {projectId,revisionId,expectedRevisionFingerprint}=f.request().data;
  return {f,options,saved,calls,storage,selection:{projectId,revisionId,expectedRevisionFingerprint},display:()=>display,
    intercept:fn=>intercept=fn,changed:user=>{auth.currentUser=user;changed(user);}};
}

test('lost signature and completion acknowledgements survive recreated workspace without storing signatures or resending',async()=>{
  const h=await harness(),original=structuredClone(h.f.model.docs.get(h.f.f.parentPath));
  const {projectId,revisionId,...signatureInput}=h.f.f.supervisor;
  let w=create(h.options);w.selectRevision(h.selection);await w.openSignoff({slotId:'supervisor'});
  h.intercept((name,value)=>{if(name==='signDailySafetyRevisionV2')throw Error('lost acknowledgement');return value;});
  assert.equal((await w.sign(signatureInput)).status,'needs-verification');
  assert.equal(h.saved.size,1);const raw=[...h.saved.values()][0];
  assert.equal(raw.includes(h.f.f.supervisor.signature),false);assert.equal(raw.includes('"signature"'),true); // kind only
  assert.equal(Object.hasOwn(JSON.parse(raw),'signature'),false);assert.equal(Object.hasOwn(JSON.parse(raw),'confirmed'),false);
  w.close();h.intercept(null);w=create(h.options);w.selectRevision(h.selection);
  assert.equal(w.recoveryState().signature,true);assert.equal((await w.confirmSignature()).status,'signature-recorded-awaiting-completion');
  assert.equal(h.calls.at(-1).name,'recoverMyDailySafetySignatureV1');assert.equal(Object.hasOwn(h.calls.at(-1).data,'signature'),false);
  assert.equal((await w.sign(signatureInput)).status,'needs-verification');assert.equal(h.f.writes(),14);
  h.intercept((name,value)=>{if(name==='finalizeDailySafetyRevisionV1')throw Error('lost acknowledgement');return value;});
  const {correlationId,idempotencyKey}=h.f.request().data;
  assert.equal((await w.finalize({correlationId,idempotencyKey})).status,'needs-verification');assert.equal(h.f.writes(),17);w.close();
  h.intercept(null);w=create(h.options);w.selectRevision(h.selection);assert.equal(w.recoveryState().completion,true);
  assert.equal((await w.confirmCompletion()).status,'revision-completed');assert.equal(h.calls.at(-1).name,'recoverMyDailySafetyCompletionV1');
  assert.equal((await w.finalize({correlationId,idempotencyKey})).status,'needs-verification');assert.equal(h.f.writes(),17);
  assert.deepEqual(h.f.model.docs.get(h.f.f.parentPath),original);assert.equal(h.saved.size,2);w.close();
});

test('descriptor write/readback failure prevents dispatch and another account cannot adopt saved intent',async()=>{
  const h=await harness();h.storage.setItem=()=>{throw Error('storage unavailable');};h.options.recoveryStore=createStore({storage:h.storage});
  let w=create(h.options);w.selectRevision(h.selection);const {correlationId,idempotencyKey}=h.f.request().data;
  assert.equal((await w.finalize({correlationId,idempotencyKey})).status,'denied');assert.equal(h.calls.length,0);w.close();
  h.storage.setItem=(k,v)=>h.saved.set(k,v);h.options.recoveryStore=createStore({storage:h.storage});
  w=create(h.options);w.selectRevision(h.selection);await w.finalize({correlationId,idempotencyKey});w.close();
  h.options.auth.currentUser={uid:h.f.f.attendee};w=create(h.options);w.selectRevision(h.selection);
  const before=h.calls.length;assert.equal((await w.confirmCompletion()).status,'needs-original-request');assert.equal(h.calls.length,before);
  assert.equal(h.saved.size,1);w.close();
});

test('account transition while explicit reload confirmation is in flight suppresses result and preserves descriptor',async()=>{
  const h=await harness();let w=create(h.options);w.selectRevision(h.selection);const {correlationId,idempotencyKey}=h.f.request().data;
  await w.finalize({correlationId,idempotencyKey});w.close();w=create(h.options);w.selectRevision(h.selection);
  let release;h.intercept((_name,value)=>new Promise(resolve=>{release=()=>resolve(value);}));
  const pending=w.confirmCompletion();for(let i=0;i<30&&!release;i++)await new Promise(resolve=>setImmediate(resolve));
  assert.equal(typeof release,'function');h.changed({uid:h.f.f.attendee});release();
  assert.deepEqual(await pending,{status:'ignored'});assert.equal(h.display(),null);assert.equal(h.saved.size,1);assert.equal(h.f.writes(),17);w.close();
});
