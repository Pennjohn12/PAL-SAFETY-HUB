// Real local browser modules and service boundary; injected DOM/Auth/transport.
// No browser, SDK, server listener, emulator, network or real-account execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {completionCurrentFixture} from './helpers/daily-safety-completion-current-fixture.mjs';
const cache=new Map();
function load(name){
  if(cache.has(name))return cache.get(name);
  let source=fs.readFileSync(new URL('../assets/js/'+name,import.meta.url),'utf8');const keys=[],values=[];
  source=source.replace(/^import \{([^}]+)\} from '\.\/([^']+)';\r?\n/gm,(_line,names,file)=>{
    const dependency=load(file);for(const key of names.split(',').map(k=>k.trim())){keys.push(key);values.push(dependency[key]);}return '';
  });
  const exports=[...source.matchAll(/export (?:function|const) (\w+)/g)].map(m=>m[1]);
  const result=new Function(...keys,source.replace(/export (function|const) /g,'$1 ')+';return {'+exports.join(',')+'};')(...values);
  cache.set(name,result);return result;
}
const {createDailySafetySignoffWorkspace:create,PAL_DAILY_SAFETY_SIGNOFF_MODE}=load('daily-safety-signoff-workspace.js');
const {createDailySafetyCompletionSdkPorts,DAILY_COMPLETION_CALLABLE_NAMES}=load('daily-safety-completion-sdk-ports.js');
const selection={projectId:'project-1',revisionId:'r_'+'1'.repeat(64),expectedRevisionFingerprint:'2'.repeat(64)};
const finalInput={correlationId:'completion-correlation-001',idempotencyKey:'completion-operation-001'};
const signInput={slotId:'supervisor',signature:'Synthetic signature',confirmed:true,correlationId:'signature-correlation-001',idempotencyKey:'signature-operation-001'};
function harness(){
  const auth={currentUser:{uid:'actor-1'}},observers=new Set(),calls=[],bindings=[];let mode='enabled',provider=null,display=null,clears=0,clearOk=true,stops=0;
  const view={clear:guard=>{clears++;if(!guard()||!clearOk)return false;display=null;return true;},render:(value,guard)=>{if(!guard())return false;display=value;return true;}};
  const options={app:{options:{projectId:'pal-safety-hub-staging'}},auth,onAuthStateChanged:(a,fn)=>{
    assert.equal(a,auth);observers.add(fn);fn(auth.currentUser);return ()=>{stops++;observers.delete(fn);};},
    getFunctions:(_app,region)=>{assert.equal(region,'us-central1');return {};},httpsCallable:(_functions,name)=>{
      bindings.push(name);return async data=>{calls.push({name,data});if(provider)return provider(name,data);
        if(name==='getMyDailySafetySignoffV1')return {data:{status:'ready-for-signoff',...data,revisionFingerprint:selection.expectedRevisionFingerprint,
          formKey:'daily-safety-meeting',documentData:{supervisor_signature:'',supervisor_date:'',signIns:[]}}};
        return {data:name.includes('Signature')||name==='signDailySafetyRevisionV2'?
          {status:'signature-recorded-awaiting-completion',signatureId:'3'.repeat(64),revisionId:data.revisionId,slotId:data.slotId,correlationId:data.correlationId}:
          {status:'revision-completed',completionId:'4'.repeat(64),revisionId:data.revisionId,correlationId:data.correlationId}};};},readActivationMode:()=>mode,view};
  return {options,auth,view,calls,bindings,provider:f=>provider=f,mode:m=>mode=m,display:()=>display,clears:()=>clears,stops:()=>stops,
    clearOk:v=>clearOk=v,changed:user=>{auth.currentUser=user;for(const fn of [...observers])fn(user);},observer:()=>[...observers][0]};
}
test('inactive fixed transport and exact same-version V2 workspace make no automatic call or finalization',async()=>{
  assert.equal(PAL_DAILY_SAFETY_SIGNOFF_MODE,'disabled');const h=harness(),w=create(h.options);
  assert.deepEqual(h.bindings,DAILY_COMPLETION_CALLABLE_NAMES);assert.equal(h.calls.length,0);assert.equal(w.selectRevision(selection),true);
  assert.equal((await w.sign(signInput)).status,'needs-signoff-view');assert.equal(h.calls.length,0);
  assert.equal((await w.openSignoff({slotId:'supervisor'})).status,'ready-for-signoff');
  assert.equal((await w.sign(signInput)).status,'signature-recorded-awaiting-completion');assert.equal(h.calls.length,2);
  assert.equal(h.calls[1].name,'signDailySafetyRevisionV2');assert.deepEqual(h.calls[1].data,{...selection,...signInput});
  assert.equal((await w.sign(signInput)).status,'needs-verification');assert.equal(h.calls.length,2);
  assert.equal((await w.confirmSignature()).status,'signature-recorded-awaiting-completion');
  assert.equal(h.calls[2].name,'reconcileDailySafetyRevisionSignatureV2');assert.equal(h.calls.some(c=>c.name==='finalizeDailySafetyRevisionV1'),false);
  assert.equal((await w.finalize(finalInput)).status,'revision-completed');assert.equal(h.calls[3].name,'finalizeDailySafetyRevisionV1');w.close();
  const off=harness();off.mode('disabled');let body=0;const opts={...off.options};delete opts.auth;delete opts.onAuthStateChanged;delete opts.view;
  assert.throws(()=>createDailySafetyCompletionSdkPorts(opts),/UNAVAILABLE/);assert.equal(off.bindings.length,0);assert.equal(body,0);
});
test('uncertain result is never resent; explicit confirmation uses exact retained request and rejects foreign receipts',async()=>{
  const h=harness(),w=create(h.options);w.selectRevision(selection);h.provider(()=>{throw Error('private provider detail');});
  assert.deepEqual(await w.finalize(finalInput),{status:'needs-verification'});
  assert.deepEqual(await w.finalize({...finalInput,idempotencyKey:'different-operation-001'}),{status:'needs-verification'});assert.equal(h.calls.length,1);
  h.provider((_name,data)=>({data:{status:'revision-completed',completionId:'4'.repeat(64),revisionId:'r_'+'5'.repeat(64),correlationId:data.correlationId}}));
  assert.deepEqual(await w.confirmCompletion(),{status:'needs-verification'});assert.equal(h.display(),null);
  assert.equal(h.calls[1].name,'reconcileDailySafetyRevisionCompletionV1');assert.deepEqual(h.calls[1].data,h.calls[0].data);
  assert.equal(w.selectRevision(selection),true);assert.deepEqual(await w.finalize(finalInput),{status:'needs-verification'});
  h.provider(null);assert.equal((await w.confirmCompletion()).status,'revision-completed');
  assert.equal(h.calls.at(-1).name,'recoverMyDailySafetyCompletionV1');assert.equal(h.calls.length,3);w.close();
});
test('account project same-UID and A-B-A changes suppress late completion and erase volatile signoff state',async()=>{
  for(const transition of ['account','same-uid','A-B-A','project','activation']){
    const h=harness(),w=create(h.options);w.selectRevision(selection);let done;
    h.provider((_name,data)=>new Promise(resolve=>{done=()=>resolve({data:{status:'revision-completed',completionId:'4'.repeat(64),revisionId:data.revisionId,correlationId:data.correlationId}});}));
    const pending=w.finalize(finalInput);assert.equal((await w.finalize(finalInput)).status,'busy');
    if(transition==='project')w.selectRevision({...selection,projectId:'project-2'});
    else if(transition==='activation'){h.mode('disabled');w.activationChanged();}
    else if(transition==='A-B-A'){h.changed({uid:'actor-2'});h.changed({uid:'actor-1'});}
    else h.changed({uid:transition==='same-uid'?'actor-1':'actor-2'});
    done();assert.deepEqual(await pending,{status:'ignored'});assert.equal(h.display(),null);assert.equal(h.calls.length,1);w.close();
  }
});
test('failed clear and retired observers cannot adopt an account or erase a replacement view',async()=>{
  const h=harness(),w=create(h.options),late=h.observer();assert.throws(()=>create(h.options),/UNAVAILABLE/);
  w.selectRevision(selection);h.clearOk(false);h.changed({uid:'actor-2'});
  assert.deepEqual(await w.finalize(finalInput),{status:'denied'});assert.equal(h.calls.length,0);
  assert.equal(w.close(),false);h.clearOk(true);assert.equal(w.close(),false);assert.throws(()=>create(h.options),/UNAVAILABLE/);
  const f=harness(),old=create(f.options),callback=f.observer();assert.equal(old.close(),true);
  const replacement=create(f.options);replacement.selectRevision(selection);await replacement.finalize(finalInput);const shown=f.display(),before=f.clears();
  callback({uid:'actor-2'});old.close();assert.equal(f.display(),shown);assert.equal(f.clears(),before);replacement.close();
  late({uid:'actor-1'});assert.equal(h.calls.length,0);
});
test('selectors and body cannot inject actor authority; malformed signature and context drift do not dispatch',async()=>{
  const h=harness(),w=create(h.options);assert.equal(w.selectRevision({...selection,actorUid:'admin'}),false);w.selectRevision(selection);
  for(const value of [{...signInput,actorUid:'admin'},{...signInput,confirmed:false},{...signInput,slotId:'attendee:9999'},{...signInput,signature:' '}])
    assert.deepEqual(await w.sign(value),{status:'denied'});
  let getter=0;const input={...signInput};Object.defineProperty(input,'signature',{enumerable:true,get(){getter++;return 'secret';}});
  assert.deepEqual(await w.sign(input),{status:'denied'});assert.equal(getter,0);assert.equal(h.calls.length,0);
  h.auth.currentUser={uid:'actor-2'};assert.deepEqual(await w.finalize(finalInput),{status:'denied'});assert.equal(h.calls.length,0);w.close();
});
test('browser to actual callable/service completion retains lost acknowledgement and confirms without a second write',async()=>{
  const f=completionCurrentFixture();await f.prepare();const h=harness();h.auth.currentUser={uid:f.f.author};
  h.provider(async(name,data)=>({data:await f.routes[name]({auth:f.f.auth(h.auth.currentUser.uid),data})}));
  const w=create(h.options),{projectId,revisionId,expectedRevisionFingerprint,...input}=f.request().data;
  w.selectRevision({projectId,revisionId,expectedRevisionFingerprint});
  const original=structuredClone(f.model.docs.get(f.f.parentPath));let lost=false;
  f.onSettled(count=>{if(count===3&&!lost){lost=true;throw Error('lost after committed completion');}});
  assert.deepEqual(await w.finalize(input),{status:'needs-verification'});assert.equal(f.writes(),17);
  assert.deepEqual(await w.finalize(input),{status:'needs-verification'});assert.equal(h.calls.length,1);
  f.onSettled(null);assert.equal((await w.confirmCompletion()).status,'revision-completed');
  assert.equal(f.writes(),17);assert.deepEqual(h.calls.map(c=>c.name),['finalizeDailySafetyRevisionV1','reconcileDailySafetyRevisionCompletionV1']);
  assert.deepEqual(f.model.docs.get(f.f.parentPath),original);assert.equal(h.display().status,'revision-completed');
  h.changed({uid:f.f.attendee});assert.equal(h.display(),null);assert.equal((await w.confirmCompletion()).status,'denied');
  w.selectRevision({projectId,revisionId,expectedRevisionFingerprint});assert.equal((await w.finalize(input)).status,'needs-verification');
  assert.equal(f.writes(),17);assert.equal(h.display(),null);w.close();
});
test('actual server denies revoked and wrong-project completion and browser never fabricates a receipt',async()=>{
  for(const invalid of ['project','revoked']){
    const f=completionCurrentFixture();await f.prepare();const h=harness();h.auth.currentUser={uid:f.f.author};
    h.provider(async(name,data)=>({data:await f.routes[name]({auth:f.f.auth(h.auth.currentUser.uid),data})}));
    const w=create(h.options),{projectId,revisionId,expectedRevisionFingerprint,...input}=f.request().data;
    w.selectRevision({projectId:invalid==='project'?'other-project':projectId,revisionId,expectedRevisionFingerprint});
    if(invalid==='revoked')f.f.auths.get(f.f.author).tokensValidAfterTime=new Date(1100000).toISOString();
    assert.deepEqual(await w.finalize(input),{status:'needs-verification'});assert.equal(f.writes(),14);assert.equal(h.display(),null);
    assert.equal(h.calls.length,1);w.close();
  }
});
test('own signer must explicitly load the exact server-authorized unsigned revision before signing',async()=>{
  const f=completionCurrentFixture();await f.prepare();const h=harness();h.auth.currentUser={uid:f.f.author};
  h.provider(async(name,data)=>({data:await f.routes[name]({auth:f.f.auth(h.auth.currentUser.uid),data})}));
  const w=create(h.options),{projectId,revisionId,expectedRevisionFingerprint}=f.request().data;
  w.selectRevision({projectId,revisionId,expectedRevisionFingerprint});
  const {projectId:ignoredProject,revisionId:ignoredRevision,expectedRevisionFingerprint:ignoredFingerprint,...signature}=f.f.supervisor;
  assert.equal((await w.sign(signature)).status,'needs-signoff-view');assert.equal(h.calls.length,0);
  const view=await w.openSignoff({slotId:'supervisor'});assert.equal(view.status,'ready-for-signoff');assert.equal(view.documentData.supervisor_signature,'');
  assert.equal(view.revisionFingerprint,expectedRevisionFingerprint);assert.ok(Object.isFrozen(view.documentData));
  assert.equal((await w.sign(signature)).status,'signature-recorded-awaiting-completion');assert.equal(f.writes(),14);
  h.changed({uid:f.f.attendee});w.selectRevision({projectId,revisionId,expectedRevisionFingerprint});
  assert.equal((await w.openSignoff({slotId:'supervisor'})).status,'denied');assert.equal(h.display(),null);
  const own=await w.openSignoff({slotId:'attendee:0'});assert.equal(own.status,'ready-for-signoff');
  h.changed(null);assert.equal(h.display(),null);assert.equal((await w.sign(signature)).status,'denied');w.close();
});
test('synchronous view callbacks cannot reenter a second dispatch before operation ownership is reserved',async()=>{
  const h=harness(),clear=h.view.clear;let armed=false,workspace,second;
  h.view.clear=guard=>{if(armed){armed=false;second=workspace.finalize(finalInput);}return clear(guard);};
  workspace=create(h.options);workspace.selectRevision(selection);armed=true;
  assert.equal((await workspace.finalize(finalInput)).status,'revision-completed');
  assert.deepEqual(await second,{status:'busy'});assert.equal(h.calls.length,1);workspace.close();
});

test('lost completion cannot be resent with new keys after reselection or same-account Auth refresh',async()=>{
  for(const transition of ['selection','same-uid','A-B-A']){
    const h=harness(),w=create(h.options);w.selectRevision(selection);
    h.provider(()=>{throw Error('lost acknowledgement');});
    assert.equal((await w.finalize(finalInput)).status,'needs-verification');
    if(transition==='same-uid')h.changed({uid:'actor-1'});
    if(transition==='A-B-A'){h.changed({uid:'actor-2'});w.selectRevision(selection);assert.equal(w.recoveryState().completion,false);h.changed({uid:'actor-1'});}
    w.selectRevision(selection);
    assert.equal((await w.finalize({...finalInput,idempotencyKey:'replacement-operation-001'})).status,'needs-verification');
    assert.equal(h.calls.length,1);assert.equal(w.recoveryState().completion,true);
    h.provider(null);assert.equal((await w.confirmCompletion()).status,'revision-completed');
    assert.equal(h.calls.at(-1).name,'recoverMyDailySafetyCompletionV1');assert.deepEqual(h.calls.at(-1).data,h.calls[0].data);w.close();
  }
});

test('in-session signature recovery retains only a locator and never resends captured proof after reselection',async()=>{
  const h=harness(),w=create(h.options);w.selectRevision(selection);await w.openSignoff({slotId:'supervisor'});
  h.provider(()=>{throw Error('lost acknowledgement');});assert.equal((await w.sign(signInput)).status,'needs-verification');
  w.selectRevision(selection);assert.deepEqual(w.recoveryState(),{signature:true,signatureSlotId:'supervisor',completion:false});
  assert.equal((await w.sign({...signInput,idempotencyKey:'replacement-signature-001'})).status,'needs-verification');
  assert.equal(h.calls.length,2);h.provider(null);
  assert.equal((await w.confirmSignature()).status,'signature-recorded-awaiting-completion');
  assert.equal(h.calls.at(-1).name,'recoverMyDailySafetySignatureV1');
  const {signature,confirmed,...locator}=h.calls[1].data;assert.deepEqual(h.calls.at(-1).data,locator);
  w.close();const next=create(h.options);next.selectRevision(selection);
  assert.deepEqual(next.recoveryState(),{signature:false,signatureSlotId:null,completion:false});next.close();
});
