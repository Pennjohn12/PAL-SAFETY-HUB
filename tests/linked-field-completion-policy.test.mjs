import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {reviewInspection:review,inspectionAttestation}=require('../functions/linked-field-completion-policy');
const catalog=require('../functions/linked-field-form-catalog.json');
const names={'scissor-lift-inspection':'operator_name'};
const signatures={'scissor-lift-inspection':'operator_signature','scaffold-checklist':'inspector_signature'};
const counts=[19,45,25,8,8,8,9].sort((a,b)=>a-b);
const forms=Object.keys(catalog.forms).filter(f=>f!=='incident-report');
function fixture(form){
  const body={date:'2026-10-24',[names[form]||'inspector_name']:'Synthetic Inspector'};
  for(const [name,rule] of Object.entries(catalog.forms[form]))if(rule.kind==='radio'){
    body[name]=rule.values.find(v=>['PASS','OK','Yes','Pass'].includes(v));
  }
  if(signatures[form])Object.assign(body,{[signatures[form]]:'Synthetic Signature',attestation_confirmed:'yes'});
  return body;
}
const denied=(form,body)=>assert.throws(()=>review(form,body),/^Error: LINKED_FIELD_COMPLETION_DENIED$/);

test('all seven exact inspection sets require date/name and all 122 answers, with no global HTML requiredness',()=>{
  assert.equal(forms.length,7);
  assert.deepEqual(forms.map(f=>Object.values(catalog.forms[f]).filter(r=>r.kind==='radio').length).sort((a,b)=>a-b),counts);
  let total=0;
  for(const form of forms){
    const data=fixture(form),result=review(form,data);
    assert.deepEqual(result,{policyVersion:'inspection-completion-v1',complete:true,hasDefects:false});
    assert.ok(Object.isFrozen(result));assert.equal(JSON.stringify(data),JSON.stringify(fixture(form)));
    for(const key of ['date',names[form]||'inspector_name',...Object.keys(data).filter(k=>catalog.forms[form][k].kind==='radio')]){
      const missing={...data};delete missing[key];denied(form,missing);
      denied(form,{...data,[key]:''});denied(form,{...data,[key]:' '});
      if(catalog.forms[form][key].kind==='radio')total++;
    }
    denied(form,{...data,date:'2026-02-30'});
    denied(form,{...data,actorUid:'forged'});
    assert.ok(Object.values(catalog.forms[form]).every(r=>r.required===false));
  }
  assert.equal(total,122);
  denied('incident-report',{incident_description:'Not an inspection'});
  denied('unknown',{});
});

test('every existing defect answer remains reportable, N/A only where offered, no OK-only completion',()=>{
  for(const form of forms){
    const data=fixture(form);
    for(const [key,rule] of Object.entries(catalog.forms[form]).filter(([,r])=>r.kind==='radio')){
      for(const value of rule.values){
        const result=review(form,{...data,[key]:value});
        assert.equal(result.hasDefects,['FAIL','NO','No','Fail'].includes(value));
      }
      if(!rule.values.includes('NA'))denied(form,{...data,[key]:'NA'});
      denied(form,{...data,[key]:'APPROVED'});
    }
  }
});

test('only existing signature forms require fresh explicit confirmation; names never imply signer authentication',()=>{
  for(const form of forms){
    const data=fixture(form),field=signatures[form];
    if(!field){assert.equal(inspectionAttestation(form,data),null);continue;}
    for(const key of [field,'attestation_confirmed']){
      const missing={...data};delete missing[key];denied(form,missing);
      for(const value of (key===field?['',' ',true]:['',' ',true,'true','no']))denied(form,{...data,[key]:value});
    }
    assert.deepEqual(inspectionAttestation(form,data),{policyVersion:'inspection-completion-v1',
      kind:'typed-name',field,typedName:'Synthetic Signature',confirmed:true});
    assert.throws(()=>inspectionAttestation(form,{}),/LINKED_FIELD_COMPLETION_DENIED/);
  }
});
