// Native DOM preparation only. Invoked ONLY in a separately approved browser run.
// No external SDK, real account, network, storage persistence or provider ports.
import {createOwnedDraftHelpers} from 'pal-fixture/owned-draft';
const check=value=>{if(!value)throw Error('LOOPBACK_DRAFT_FIXTURE_DENIED');};
export function runOwnedDraftDomFixture(){
  const guard=globalThis.__palNativeGuard,root=document.getElementById('fixture');
  const keys=['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist',
    'ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist'];
  for(const key of keys){
    const page=document.createElement('section');page.id=key;page.className='page active';
    const form=document.createElement('form');form.dataset.saveKey=key;
    const field=document.createElement('input');field.name='inspector_name';
    const attestation=document.createElement('input');attestation.name='attestation_confirmed';attestation.type='checkbox';attestation.value='yes';
    form.append(field,attestation);page.append(form);root.append(page);
    let uid=null;const rows=new Map(),reads=[];
    const actor={location:{search:''},readPalReuseActor:()=>uid,toastPalMessage:()=>{}};
    const storage={getItem:k=>{reads.push(k);return rows.get(k)||null;},setItem:(k,v)=>rows.set(k,v),
      removeItem:()=>{throw Error('LOOPBACK_DRAFT_DELETION_DENIED');}};
    const helpers=createOwnedDraftHelpers({document,window:actor,localStorage:storage,URLSearchParams});
    rows.set('pal-'+key,JSON.stringify({inspector_name:'Synthetic legacy draft'}));
    helpers.restore();check(field.value===''&&page.hidden&&!reads.length);
    uid='synthetic-A';helpers.authChanged();field.value='Synthetic owner edit';attestation.checked=true;
    check(helpers.save(key,helpers.collect(form)));
    const raw=rows.get('pal-owner-draft-v1:synthetic-A:'+key);check(raw&&!JSON.parse(raw).documentData.attestation_confirmed);
    uid='synthetic-B';helpers.authChanged();uid='synthetic-A';helpers.authChanged();
    check(page.hidden&&page.inert&&field.value==='Synthetic owner edit'&&!helpers.access(page)());
    check(!helpers.save(key,{inspector_name:'Must not overwrite'}));check(rows.get('pal-owner-draft-v1:synthetic-A:'+key)===raw);
    // Fresh helper lifetime models reload; this is NOT browser-storage durability.
    const fresh=createOwnedDraftHelpers({document,window:actor,localStorage:storage,URLSearchParams});
    field.value='';attestation.checked=true;fresh.authChanged();
    check(field.value==='Synthetic owner edit'&&!attestation.checked&&!page.hidden);
    check(rows.get('pal-'+key)===JSON.stringify({inspector_name:'Synthetic legacy draft'}));
    page.remove();
  }
  check(!guard.failed);guard.stages.push('OWNED_DRAFT_NATIVE_CONTROLS_ALL_SEVEN');
  // DOM property callback reentry: an older fill must not reveal retired work.
  const page=document.createElement('section');page.id='harness-checklist';page.className='page active';
  const form=document.createElement('form');form.dataset.saveKey=page.id;const input=document.createElement('input');input.name='inspector_name';
  form.append(input);page.append(form);root.append(page);let uid='synthetic-A',helpers;
  const actor={location:{search:''},readPalReuseActor:()=>uid,toastPalMessage:()=>{}};
  helpers=createOwnedDraftHelpers({document,window:actor,URLSearchParams,localStorage:{getItem:()=>{
    uid='synthetic-B';helpers.authChanged();return JSON.stringify({version:'pal-owner-draft-v1',actorUid:'synthetic-A',formKey:page.id,documentData:{inspector_name:'Stale'}});
  },setItem:()=>{throw Error('UNEXPECTED_WRITE');},removeItem:()=>{throw Error('UNEXPECTED_DELETE');}}});
  helpers.authChanged();check(page.hidden&&page.inert&&input.value==='');page.remove();
  check(!guard.failed);guard.stages.push('OWNED_DRAFT_NATIVE_REENTRANT_RETIREMENT');
  const copied=document.createElement('section');copied.id='harness-checklist';copied.className='page active';
  const copyForm=document.createElement('form');copyForm.dataset.saveKey=copied.id;
  const name=document.createElement('input');name.name='inspector_name';copyForm.append(name);copied.append(copyForm);root.append(copied);
  let owner='synthetic-A';const handoff=JSON.stringify({version:'pal-owner-copy-v1',actorUid:owner,formKey:copied.id,
    documentData:{inspector_name:'Synthetic copy'}});
  const copyActor={location:{search:'?employeeCenter=1&reuse=1&form='+copied.id},readPalReuseActor:()=>owner,toastPalMessage:()=>{}};
  const copyHelpers=createOwnedDraftHelpers({document,window:copyActor,URLSearchParams,
    localStorage:{getItem:()=>{throw Error('COPY_MUST_NOT_RESTORE_DRAFT');}},sessionStorage:{getItem:()=>handoff}});
  copyHelpers.authChanged();copyHelpers.copyAuthChanged();check(name.value==='Synthetic copy'&&!copied.hidden);
  name.value='Synthetic edited copy';owner='synthetic-B';copyHelpers.authChanged();copyHelpers.copyAuthChanged();
  check(copied.hidden&&copied.inert&&name.value==='Synthetic edited copy'&&!copyHelpers.access(copied)());copied.remove();
  check(!guard.failed);guard.stages.push('OWNED_COPY_NATIVE_DRAFT_COMPOSITION');
}
