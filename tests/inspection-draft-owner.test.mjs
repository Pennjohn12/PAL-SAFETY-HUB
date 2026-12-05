// Saved inline helpers with synthetic Auth/DOM/storage only; no browser/SDK.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {pendingFixture} from './helpers/linked-field-pending-fixture.mjs';
import {serverRecoveryClient} from './helpers/linked-field-server-recovery-client.mjs';
import {inspectionDraftFixture as fixture,inspectionKeys as keys,inspectionHome as html} from './helpers/inspection-draft-owner-fixture.mjs';
test('seven drafts wait for observed matching Auth and never read or migrate legacy ownerless keys',()=>{
  for(const key of keys){const f=fixture(key);f.storage.set('pal-'+key,JSON.stringify({inspector_name:'Legacy private'}));
    f.storage.set(f.ownerKey('A'),JSON.stringify(f.saved('A')));f.live('A');f.c.restoreForms();
    assert.equal(f.field.value,'');assert.equal(f.page.hidden,true);assert(!f.reads.some(k=>k.startsWith('pal-owner-draft-v1:')));
    f.emit('A');assert.equal(f.field.value,'Synthetic A');assert.equal(f.confirm.checked,false);assert.equal(f.page.hidden,false);
    assert(!f.reads.includes('pal-'+key));assert.equal(f.storage.size,2);
  }
});
test('owner-bound save is exact, preserves legacy bytes, and fresh instance restores only that owner',()=>{
  for(const key of keys){const f=fixture(key),legacy='{"legacy":"keep"}';f.storage.set('pal-'+key,legacy);f.emit('A');
    f.field.value='Unfinished A';const data=f.c.formToJSON(f.form);assert.equal(f.c.savePalFormLocally(key,data),true);
    const raw=f.storage.get(f.ownerKey('A')),record=JSON.parse(raw);assert.equal(record.actorUid,'A');assert(!Object.hasOwn(record.documentData,'attestation_confirmed'));
    const g=fixture(key);g.storage.set(g.ownerKey('A'),raw);g.emit('A');assert.equal(g.field.value,'Unfinished A');
    const b=fixture(key);b.storage.set(b.ownerKey('A'),raw);b.emit('B');assert.equal(b.field.value,'');assert.equal(f.storage.get('pal-'+key),legacy);
  }
});
test('every observed transition retires edited draft and serialization submission previews through A B A',()=>{
  for(const next of [null,'A','B']){const f=fixture();f.emit('A');f.field.value='Retained edit';
    assert.equal(f.c.savePalFormLocally(f.page.id,{inspector_name:f.field.value}),true);
    const before=[...f.storage],guard=f.c.captureEmployeeFormReuseSubmission();let closes=0;
    f.c.registerEmployeeFormReusePreview(f.page,{close(){closes++;}});
    f.emit(next);f.emit('B');f.emit('A');assert.equal(f.page.hidden,true);assert.equal(f.page.inert,true);
    assert.equal(f.field.value,'Retained edit');assert.equal(guard(),false);assert.equal(f.c.savePalFormLocally(f.page.id,{}),false);
    assert.equal(Object.keys(f.c.formToJSON(f.form)).length,0);assert.deepEqual([...f.storage],before);assert.equal(closes,1);
  }
});
test('wrong-owner malformed and wrong-form draft envelopes stay held with fixed messages and preserved bytes',()=>{
  for(const mutate of [r=>{r.actorUid='B';},r=>{r.version='old';},r=>{r.formKey='incident-report';},r=>{r.documentData=[];},r=>{r.extra=true;}]){
    const f=fixture(),record=f.saved('A');mutate(record);const raw=JSON.stringify(record);f.storage.set(f.ownerKey('A'),raw);f.emit('A');
    assert.equal(f.field.value,'');assert.equal(f.page.hidden,true);assert.equal(f.c.savePalFormLocally(f.page.id,{}),false);
    assert.equal(f.storage.get(f.ownerKey('A')),raw);assert(!f.messages.join('').includes('Synthetic'));
  }
});
test('storage and control callback Auth reentry never reveal or save the previous draft as the next owner',()=>{
  for(const stage of ['read','write','control']){const f=fixture();f.storage.set(f.ownerKey('A'),JSON.stringify(f.saved('A')));let once=false;
    const change=()=>{if(!once){once=true;f.emit('B');}};
    if(stage==='read')f.hook(s=>{if(s==='read')change();});
    if(stage==='control')Object.defineProperty(f.field,'value',{get:()=>'',set:change});
    f.emit('A');
    if(stage==='write'){f.hook(s=>{if(s==='write')change();});assert.equal(f.c.savePalFormLocally(f.page.id,{}),false);}
    assert.equal(f.page.hidden,true);assert.equal(f.page.inert,true);assert(!f.storage.has(f.ownerKey('B')));
  }
});
test('live UID drift storage failure and stale navigation fail closed without deleting or leaking errors',()=>{
  const f=fixture();f.emit('A');const guard=f.c.captureEmployeeFormReuseSubmission();f.live('B');assert.equal(guard(),false);
  assert.equal(f.c.savePalFormLocally(f.page.id,{}),false);
  const g=fixture();g.emit('A');g.fail();assert.equal(g.c.savePalFormLocally(g.page.id,{}),false);assert(!g.messages.join('').includes('PRIVATE'));
  const h=fixture();h.emit('A');const old=h.c.captureEmployeeFormReuseSubmission();h.c.document.querySelector=()=>({id:h.page.id});assert.equal(old(),false);
});

test('same-UID observer reentry inside freshness read retires the captured guard without adopting old work',()=>{
  const f=fixture();f.emit('A');f.field.value='Keep edited';const guard=f.c.captureInspectionDraftPageAccess(f.page);
  let once=false;f.readerHook(()=>{if(!once){once=true;f.emit('A');}});
  assert.equal(guard(),false);assert.equal(f.page.hidden,true);assert.equal(f.field.value,'Keep edited');assert.equal(f.writes.length,0);
});

test('copy prefill wins over owned draft restore and other form keys retain anonymous local save behavior',()=>{
  const f=fixture();f.storage.set(f.ownerKey('A'),JSON.stringify(f.saved('A')));
  f.window.location.search='?reuse=1&form='+f.page.id;f.field.value='Copy path owns prefill';f.emit('A');
  assert.equal(f.field.value,'Copy path owns prefill');assert.equal(f.reads.length,0);
  const g=fixture('toolbox-talk');assert.equal(g.c.captureInspectionDraftPageAccess(g.page)(),true);
  assert.equal(g.c.captureEmployeeFormReuseSubmission()(g.page,'unrelated-legacy-save-key'),true);
  assert.equal(g.c.savePalFormLocally('toolbox-talk',{notes:'Ordinary anonymous'}),true);
  assert.equal(JSON.parse(g.storage.get('pal-toolbox-talk')).notes,'Ordinary anonymous');
  assert.equal(g.storage.size,1);assert.equal(g.c.inspectionDraftSession().pages.size,0);
});

test('actual Submit composes draft owner with delayed secure reply and legacy project lookup without stale dispatch',async()=>{
  for(const phase of ['before','secure-reply','legacy-lookup','legacy-positive']){
    const f=fixture();f.emit('A');const button={disabled:false,matches:()=>true};f.c.document.activeElement=button;
    const ready=Promise.withResolvers(),release=Promise.withResolvers();let dispatches=0;
    f.window.setTimeout=()=>{throw Error('Unexpected navigation');};
    Object.assign(f.c,{palDocumentSubmissionInFlight:false,PAL_LINKED_INSPECTION_SUBMISSION_MODE:phase.startsWith('legacy')?'disabled':'enabled',
      isLinkedInspection:()=>true,getActiveDocumentForm:()=>({active:f.page,form:f.form,data:{inspector_name:'Synthetic A'}}),
      palLinkedInspectionSubmission:{submit:async()=>{dispatches++;ready.resolve();await release.promise;return {status:'acknowledged'};}},
      canUseLegacyFieldForm:()=>true,findProjectForDocument:async()=>{ready.resolve();await release.promise;return {id:'synthetic-project'};},
      getDocumentProjectHints:()=>({}),palCurrentUser:{uid:'A'},serverTimestamp:()=>({}),db:{},
      collection:()=>({}),addDoc:async()=>{dispatches++;},setStoredCurrentProject:()=>{},console:{error(){throw Error('Unexpected failure');}}});
    const start=html.indexOf('    async function submitActiveDocumentToProject()'),end=html.indexOf('    function escapeHtml(',start);
    vm.runInContext(html.slice(start,end),f.c);
    if(phase==='before')f.emit('B');const pending=f.c.submitActiveDocumentToProject();
    if(phase!=='before'){await ready.promise;if(phase!=='legacy-positive')f.emit('B');release.resolve();}
    await pending;assert.equal(dispatches,phase==='secure-reply'||phase==='legacy-positive'?1:0);
    assert.equal(button.disabled,false);
    if(phase!=='legacy-positive')assert(!f.messages.join('').includes('acknowledged'));
    assert(!f.storage.has(f.ownerKey('B')));
  }
});

test('owned draft reload joins actual server pending lost-ack confirmation and authorized history without replay or deleting held work',async()=>{
  for(const type of keys){
    const h=pendingFixture(),body=h.body(type),saved=fixture(type),restored=fixture(type);
    function installControls(f,payload,blank=false){
      const controls=Object.entries(payload).map(([name,value])=>({name,type:name==='attestation_confirmed'?'checkbox':'text',
        value:blank?'':value,checked:!blank,closest:()=>null}));
      f.page.querySelectorAll=()=>controls;return controls;
    }
    installControls(saved,body.boundedFormPayload);saved.emit('auth-1');
    saved.storage.set('pal-'+type,'{"legacy":"preserve"}');
    assert.equal(saved.c.savePalFormLocally(type,saved.c.formToJSON(saved.form)),true);
    const raw=saved.storage.get(saved.ownerKey('auth-1')),controls=installControls(restored,body.boundedFormPayload,true);
    restored.storage.set(restored.ownerKey('auth-1'),raw);restored.emit('auth-1');
    const confirmation=controls.find(c=>c.name==='attestation_confirmed');
    if(confirmation){assert.equal(confirmation.checked,false);confirmation.value='yes';confirmation.checked=true;}
    const final=structuredClone(restored.c.collectNamedDocumentFields(restored.page));
    assert.deepEqual(final,body.boundedFormPayload);
    const first=serverRecoveryClient(h);first.select(type);assert.equal(first.calls.length,0);
    assert.deepEqual(await first.api.begin({...body,boundedFormPayload:final}),{status:'needs-verification'});
    assert.equal(first.calls.filter(n=>n==='submitLinkedEmployeeFieldFormV2').length,1);
    const serverRows=structuredClone([...h.f.docs]);first.close();
    const fresh=serverRecoveryClient(h);fresh.select(type);assert.equal(fresh.calls.length,0);
    const entry=await fresh.api.open((await fresh.api.list()).items[0].pendingId);
    const result=await fresh.api.confirm(entry.request);assert.equal(result.status,'confirmed');
    assert(!fresh.calls.includes('submitLinkedEmployeeFieldFormV2'));
    assert.equal((await fresh.history.load(result.result.submissionId)).status,'loaded');
    assert.deepEqual(fresh.visible().documentData,final);assert.deepEqual([...h.f.docs],serverRows);
    restored.emit(null);fresh.emit(null);assert.equal(restored.page.hidden,true);assert.equal(fresh.visible(),null);
    assert.equal(restored.storage.get(restored.ownerKey('auth-1')),raw);
    assert.equal(saved.storage.get('pal-'+type),'{"legacy":"preserve"}');
    fresh.close();assert.equal(fresh.observers.size,0);
  }
});

test('job-number synchronization preserves held inspection edits and never publishes owned inspection hints into shared storage',()=>{
  for(const key of keys){const section=html.slice(html.indexOf('<section class="page" id="'+key+'">')).split('</section>')[0];
    assert.match(section,/name="linked_job_number"[^>]*oninput="syncJobNumber\(this.value,this\)"/);}
  const f=fixture();f.emit('A');const inspection={value:'Owner job edit',closest:()=>f.page},ordinary={value:'Ordinary job',closest:()=>({id:'daily-report'})};
  f.c.document.querySelectorAll=s=>s==='.job-number-field'?[inspection,ordinary]:s==='form[data-save-key]'?[f.form]:[];
  const start=html.indexOf('function syncJobNumber('),end=html.indexOf('    function openTalk(',start);
  vm.runInContext(html.slice(start,end),f.c);
  f.c.syncJobNumber('Owner job update',inspection);
  assert.equal(inspection.value,'Owner job update');assert.equal(ordinary.value,'Ordinary job');
  assert(!f.storage.has('pal-shared-job-number'));
  f.emit('B');f.c.syncJobNumber('Other account job');
  assert.equal(inspection.value,'Owner job update');assert.equal(ordinary.value,'Other account job');
  assert.equal(f.storage.get('pal-shared-job-number'),'Other account job');
  const before=[...f.storage];f.c.syncJobNumber('Stale callback',inspection);
  assert.equal(inspection.value,'Owner job update');assert.deepEqual([...f.storage],before);
});
