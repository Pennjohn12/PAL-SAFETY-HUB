// Evaluate ONLY extracted local plain helper factories in a built-in VM with
// synthetic DOM/Auth/storage/RPC; no module graph/SDK/native browser evaluation.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {buildLoopbackDomSource} from '../tools/package8-loopback-dom-source.mjs';
import {inspectionDraftFixture} from './helpers/inspection-draft-owner-fixture.mjs';
import {fieldWorkflowWriteAllowed,FIELD_WORKFLOW_HOLD_MESSAGE,PAL_FIELD_WORKFLOW_DELIVERY_MODE} from '../assets/js/field-workflow-delivery-policy.js';
const built=buildLoopbackDomSource();
const imports=JSON.parse(/<script type="importmap">([\s\S]*?)<\/script>/.exec(built.html)[1]).imports;
const source=key=>Buffer.from(imports[key].split(',')[1],'base64').toString();
const helpers=source('pal-fixture/owned-draft').replace('export function createOwnedDraftHelpers','function createOwnedDraftHelpers');
function fixture(){return inspectionDraftFixture('harness-checklist',c=>{
  vm.runInContext(helpers+'\nglobalThis.generated=createOwnedDraftHelpers({document,window,localStorage,URLSearchParams});',c,{timeout:500});
  c.handleInspectionDraftAuthChange=c.generated.authChanged;c.captureInspectionDraftPageAccess=c.generated.access;
  c.savePalFormLocally=c.generated.save;c.formToJSON=c.generated.collect;
});}
test('generated owned factory actually restores saves and retires exact helper state without missing lexical dependencies',()=>{
  const f=fixture();f.storage.set(f.ownerKey('A'),JSON.stringify(f.saved('A')));f.c.generated.restore();assert.equal(f.field.value,'');assert.equal(f.reads.length,0);
  f.emit('A');assert.equal(f.field.value,'Synthetic A');assert.equal(f.confirm.checked,false);f.field.value='Generated edited work';
  assert.equal(f.c.generated.save(f.page.id,f.c.generated.collect(f.form)),true);const raw=f.storage.get(f.ownerKey('A'));
  const fresh=fixture();fresh.storage.set(fresh.ownerKey('A'),raw);fresh.emit('A');assert.equal(fresh.field.value,'Generated edited work');
  const guard=f.c.generated.access(f.page);f.emit('B');f.emit('A');assert.equal(guard(),false);assert.equal(f.page.hidden,true);
  assert.equal(f.field.value,'Generated edited work');assert.equal(f.storage.get(f.ownerKey('A')),raw);assert.equal(f.c.generated.save(f.page.id,{}),false);
});
test('generated helper storage callback reentry preserves held bytes and cannot reveal stale owner fields',()=>{
  const f=fixture();const raw=JSON.stringify(f.saved('A'));f.storage.set(f.ownerKey('A'),raw);let once=false;
  f.hook(stage=>{if(stage==='read'&&!once){once=true;f.emit('B');}});f.emit('A');
  assert.equal(f.field.value,'');assert.equal(f.page.hidden,true);assert.equal(f.storage.get(f.ownerKey('A')),raw);assert.equal(f.writes.length,0);
});
test('generated inline Submit actually composes generated draft guard and ignores late account-changed secure acknowledgement',async()=>{
  const f=fixture();f.emit('A');let dispatched=0;const ready=Promise.withResolvers(),release=Promise.withResolvers();
  const button={disabled:false,matches:()=>true};f.c.document.activeElement=button;
  f.c.ports={fieldWorkflowWriteAllowed,FIELD_WORKFLOW_HOLD_MESSAGE,PAL_FIELD_WORKFLOW_DELIVERY_MODE,document:f.c.document,window:f.window,URLSearchParams,isLinkedInspection:()=>true,PAL_LINKED_INSPECTION_SUBMISSION_MODE:'enabled',
    getActiveDocumentForm:()=>({active:f.page,form:f.form,data:{inspector_name:'Synthetic A'}}),
    palLinkedInspectionSubmission:{submit:async()=>{dispatched++;ready.resolve();await release.promise;return{status:'acknowledged'};}}};
  vm.runInContext(source('pal-fixture/inline-submit').replace('export function createFixtureSubmit','function createFixtureSubmit')+
    '\nglobalThis.submitGenerated=createFixtureSubmit(ports);',f.c,{timeout:500});
  const pending=f.c.submitGenerated();await ready.promise;f.emit('B');release.resolve();await pending;
  assert.equal(dispatched,1);assert.equal(button.disabled,false);assert(!f.messages.join('').includes('acknowledged'));assert.equal(f.page.hidden,true);
  await f.c.submitGenerated();assert.equal(dispatched,1);assert.equal(f.writes.length,0);
});
