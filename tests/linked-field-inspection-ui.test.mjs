import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
const catalog=JSON.parse(fs.readFileSync(new URL('../functions/linked-field-form-catalog.json',import.meta.url),'utf8'));
function definition(name){
  const marker='    function '+name+'(',start=html.indexOf(marker);
  assert.ok(start>=0);assert.equal(html.indexOf(marker,start+1),-1);
  const tail=html.slice(start+marker.length),next=/\n    (?:async )?function /.exec(tail);
  assert.ok(next);return html.slice(start,start+marker.length+next.index);
}
function context(names,values={}){
  const c=vm.createContext(values);
  if(names.some(name=>['applyEmployeeFormReuse','collectNamedDocumentFields','formToJSON'].includes(name))){
    c.window ||= {};
    c.window.readPalReuseActor ||= ()=> 'synthetic-A';
    if(c.document)c.document.querySelector ||= ()=>c.document.getElementById(new URLSearchParams(c.window.location.search).get('form')||'scaffold-checklist');
    for(const name of ['employeeFormReuseSession','readEmployeeFormReuseActor','holdEmployeeFormReuseView','employeeFormReuseFresh','captureEmployeeFormReusePageAccess'])vm.runInContext(definition(name),c,{timeout:200});
  }
  for(const name of names)vm.runInContext(definition(name),c,{timeout:200});
  return c;
}
function controls(){
  const confirmation={name:'attestation_confirmed',type:'checkbox',value:'yes',checked:true};
  const signature={name:'inspector_signature',type:'text',value:'Typed Name',closest:()=>null};
  const data=[{name:'date',type:'date',value:'2026-10-24'},
    {name:'inspector_name',type:'text',value:'Inspector'},
    {name:'scaffold_1',type:'radio',value:'Yes',checked:false},
    {name:'scaffold_1',type:'radio',value:'No',checked:true},signature,confirmation,
    {name:'disabled_control',type:'text',value:'Never serialized',disabled:true}];
  const page={id:'scaffold-checklist',style:{setProperty(){},removeProperty(){}},querySelectorAll:()=>data,
    querySelector:selector=>selector.includes('attestation_confirmed')?confirmation:null};
  const form={dataset:{saveKey:page.id},closest:()=>page,elements:{}};
  return {data,page,form,confirmation,signature};
}
const ordinaryTypes=['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist',
  'ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist'];
function representativeControls(formKey){
  const f=controls(),schema=catalog.forms[formKey],field=kind=>Object.entries(schema).find(([,value])=>value.kind===kind)?.[0];
  f.page.id=formKey;f.form.dataset.saveKey=formKey;
  f.data[0].name=field('date');f.data[1].name=field('text');
  const radio=field('radio'),values=schema[radio].values;
  f.data[2].name=f.data[3].name=radio;f.data[2].value=values[0];f.data[3].value=values[1];
  const textarea=field('textarea');if(textarea)f.data.push({name:textarea,type:'textarea',value:'Synthetic multiline\nordinary notes'});
  return f;
}

test('seven supported inspection scopes round-trip actual named radio text date and textarea fields without cached attestation',()=>{
  for(const formKey of ordinaryTypes){
    const f=representativeControls(formKey),c=context(['inspectionDraftScope','collectNamedDocumentFields','formToJSON','fillForm','resetInspectionAttestation']);
    const saved=c.formToJSON(f.form),snapshot=JSON.stringify(saved);assert.ok(!Object.hasOwn(saved,'attestation_confirmed'));
    for(const control of f.data){if(control.type==='radio'||control.type==='checkbox')control.checked=false;else control.value='';}
    f.confirmation.checked=true;c.fillForm(f.form,saved);
    assert.equal(f.data[2].checked,false);assert.equal(f.data[3].checked,true);assert.equal(f.confirmation.checked,false);
    assert.equal(JSON.stringify(c.formToJSON(f.form)),snapshot);assert.equal(JSON.stringify(saved),snapshot);
  }
});

test('seven-type Copy Review resets actual date fields and signatures, preserves answers and source, and inserts review exactly once',()=>{
  for(const formKey of ordinaryTypes){
    const f=representativeControls(formKey),source={date:'2026-10-01',completed_date:'2026-10-02',inspector_signature:'Prior signature',attestation_confirmed:'yes'};
    for(const control of f.data)if(!['checkbox','radio'].includes(control.type))source[control.name]=control.value;
    source[f.data[2].name]=f.data[2].value;const original=JSON.stringify(source);let insertions=0,inserted=false;
    const box={style:{}},parent={insertBefore(){insertions++;inserted=true;}};
    f.page.querySelector=selector=>selector==='.pal-reuse-review-box'?(inserted?box:null):selector==='.toolbar'?{parentNode:parent}:null;
    const c=context(['applyEmployeeFormReuse'],{URLSearchParams,window:{location:{search:'?employeeCenter=1&reuse=1'}},
      sessionStorage:{getItem:()=>JSON.stringify({version:'pal-owner-copy-v1',actorUid:'synthetic-A',formKey,documentData:source})},document:{getElementById:()=>f.page,createElement:()=>box}});
    c.applyEmployeeFormReuse(formKey);
    assert.equal(f.data[0].value,'',formKey+' copied date');assert.equal(f.signature.value,'');assert.equal(f.confirmation.checked,false);
    assert.equal(f.data[2].checked,true);assert.equal(f.data[3].checked,false);assert.equal(JSON.stringify(source),original);
    c.applyEmployeeFormReuse(formKey);assert.equal(insertions,1);assert.match(box.innerHTML,/pal-reuse-review-confirm/);
  }
});

test('existing named-control helpers preserve repeated checkbox arrays and select/textarea values without widening form scope',()=>{
  const f=controls(),extra=[{name:'fixture_choices',type:'checkbox',value:'A',checked:true},{name:'fixture_choices',type:'checkbox',value:'B',checked:true},
    {name:'fixture_choices',type:'checkbox',value:'C',checked:false},{name:'fixture_select',type:'select-one',value:'safe-option'},
    {name:'fixture_notes',type:'textarea',value:'First\nSecond'}];
  f.data.push(...extra);const c=context(['inspectionDraftScope','collectNamedDocumentFields','formToJSON','fillForm','resetInspectionAttestation']);
  const saved=c.formToJSON(f.form);assert.deepEqual(Array.from(saved.fixture_choices),['A','B']);
  for(const control of extra){control.value=control.type==='checkbox'?control.value:'';control.checked=false;}
  f.confirmation.checked=true;c.fillForm(f.form,saved);
  assert.deepEqual(extra.slice(0,3).map(x=>x.checked),[true,true,false]);assert.equal(extra[3].value,'safe-option');assert.equal(extra[4].value,'First\nSecond');
  assert.equal(f.confirmation.checked,false);f.form.dataset.saveKey='other';assert.equal(c.inspectionDraftScope(f.form),null);
});
test('targeted markup maps existing signatures/name explicitly, preserves warnings, and never adds required draft blockers',()=>{
  for(const [form,field,id] of [['scissor-lift-inspection','operator_signature','scissor-inspection-fields'],
    ['scaffold-checklist','inspector_signature','scaffold-inspection-fields']]){
    const section=html.slice(html.indexOf('<section class="page" id="'+form+'">')).split('</section>')[0];
    assert.equal((section.match(new RegExp('name="'+field+'"','g'))||[]).length,1);
    assert.match(section,new RegExp('name="'+field+'" form="'+id+'"'));
    assert.match(section,/name="attestation_confirmed" value="yes"/);
    assert.doesNotMatch(section,/\srequired(?:\s|>|=)/);
    assert.ok(catalog.forms[form][field]);assert.ok(catalog.forms[form].attestation_confirmed);
  }
  assert.match(html,/Do NOT use any scaffold where items are marked NO/);
  assert.ok(catalog.forms['scaffold-checklist'].inspector_name);
  for(const [form,fields] of Object.entries(catalog.forms))if(!['scaffold-checklist','scissor-lift-inspection'].includes(form)){
    assert.ok(!Object.hasOwn(fields,'attestation_confirmed'));
  }
});

test('actual named collector serializes selected answers and signatures; draft save omits confirmation and accepts partial data',()=>{
  const f=controls();const c=context(['inspectionDraftScope','collectNamedDocumentFields','formToJSON']);
  const final=c.collectNamedDocumentFields(f.page);
  assert.equal(final.scaffold_1,'No');assert.equal(final.inspector_signature,'Typed Name');
  assert.equal(final.attestation_confirmed,'yes');assert.ok(!Object.hasOwn(final,'disabled_control'));
  const draft=c.formToJSON(f.form);assert.equal(draft.inspector_signature,'Typed Name');
  assert.equal(draft.scaffold_1,'No');assert.ok(!Object.hasOwn(draft,'attestation_confirmed'));
  f.data[0].value='';f.data[3].checked=false;
  assert.equal(c.formToJSON(f.form).date,'');assert.ok(!Object.hasOwn(c.formToJSON(f.form),'scaffold_1'));
});

test('actual draft restore restores radio selection/name/signature but always unchecks cached final confirmation',()=>{
  const f=controls();const c=context(['inspectionDraftScope','fillForm','resetInspectionAttestation']);
  c.fillForm(f.form,{scaffold_1:'Yes',inspector_name:'Restored Inspector',inspector_signature:'Restored Name',attestation_confirmed:'yes'});
  assert.equal(f.data[2].checked,true);assert.equal(f.data[3].checked,false);
  assert.equal(f.data[1].value,'Restored Inspector');assert.equal(f.signature.value,'Restored Name');
  assert.equal(f.confirmation.checked,false);
});

test('non-inspection draft helpers retain existing form-only behavior instead of expanding sensitive form scope',()=>{
  const f=controls();f.page.id='new-hire-sensitive';f.form.dataset.saveKey=f.page.id;
  const c=context(['inspectionDraftScope','formToJSON'],{FormData:class{constructor(form){assert.equal(form,f.form);}forEach(fn){fn('Form only','existing');}}});
  assert.equal(c.inspectionDraftScope(f.form),null);
  assert.deepEqual(JSON.parse(JSON.stringify(c.formToJSON(f.form))),{existing:'Form only'});
});

test('actual typed signature initialization preserves named input; edits and clear revoke confirmation and clear serialized value',()=>{
  const f=controls(),listeners={},display={textContent:'',classList:{toggle(){},remove(){}}};
  const wrap={dataset:{},closest:()=>f.page,querySelector:s=>s==='.sig-clear'?button:s==='.typed-signature-input'?f.signature:s==='.typed-signature-display'?display:null,
    insertBefore(){}};
  const button={closest:()=>wrap};
  f.page.dataset={};f.page.addEventListener=(type,fn)=>{listeners[type]=fn;};
  Object.assign(f.signature,{id:'',closest:()=>wrap,matches:()=>true,addEventListener:(type,fn)=>{listeners.signature=fn;}});
  const c=context(['initSigPad','resetInspectionAttestation','clearSig'],{document:{createElement:tag=>{assert.equal(tag,'div');return display;}}});
  c.initSigPad(f.signature);assert.equal(f.signature.name,'inspector_signature');assert.equal(display.textContent,'Typed Name');
  f.confirmation.checked=true;listeners.change({target:f.confirmation});assert.equal(f.confirmation.checked,true);
  listeners.input({target:{name:'scaffold_1'}});assert.equal(f.confirmation.checked,false);
  f.confirmation.checked=true;f.signature.value='Changed';listeners.signature();listeners.input({target:f.signature});
  assert.equal(display.textContent,'Changed');assert.equal(f.confirmation.checked,false);
  f.confirmation.checked=true;c.clearSig(button);assert.equal(f.signature.value,'');assert.equal(display.textContent,'Signature');assert.equal(f.confirmation.checked,false);
});

test('actual reuse clears signatures and confirmation even when prior record omits them',()=>{
  const f=controls(),parent={insertBefore(){}},box={style:{}};
  f.page.querySelector=selector=>selector==='.toolbar'?{parentNode:parent}:null;
  const c=context(['applyEmployeeFormReuse'],{URLSearchParams,
    window:{location:{search:'?employeeCenter=1&reuse=1'}},
    sessionStorage:{getItem:()=>JSON.stringify({version:'pal-owner-copy-v1',actorUid:'synthetic-A',formKey:f.page.id,documentData:{scaffold_1:'Yes'}})},
    document:{getElementById:()=>f.page,createElement:()=>box}});
  c.applyEmployeeFormReuse(f.page.id);
  assert.equal(f.signature.value,'');assert.equal(f.confirmation.checked,false);assert.equal(f.data[2].checked,true);assert.equal(f.data[3].checked,false);
  assert.equal(f.data[0].value,'');
  assert.match(box.innerHTML,/id="pal-reuse-review-confirm"/);assert.doesNotMatch(box.innerHTML,/name="reuse_review_confirmed"/);
});

test('all checked-in inline scripts parse without evaluating app initialization or connecting SDKs',()=>{
  let count=0;
  for(const match of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)){
    if(/\bsrc\s*=/.test(match[1])||!match[2].trim()||/type=["'](?:module|application\/ld\+json)["']/.test(match[1]))continue;
    new vm.Script(match[2]);count++;
  }
  assert.ok(count>0);
});
