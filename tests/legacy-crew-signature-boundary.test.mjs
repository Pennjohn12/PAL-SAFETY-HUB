// Saved production functions, synthetic Firestore/Auth/DOM ports only.
// These tests do not evaluate rules, execute an SDK, or prove browser acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { canUseLegacyFieldForm } from '../assets/js/legacy-field-form-boundary.js';
import {publicSafetySignedView} from '../assets/js/security/public-links.js';
const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const loader=page.slice(page.indexOf('  async function loadProjectFieldForms('),page.indexOf('  function prettyFieldLabel('));
const signer=page.slice(page.indexOf('  function isLegacyCrewSignatureForm('),page.indexOf('  async function loadPublicSafetySignature('));
assert.ok(loader.length>1000&&signer.length>1000);
const markers=['schemaVersion','operationId','requestFingerprint','binding','completion','payload','attestation'];
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return{promise,resolve,reject};};
const form=(id='ordinary')=>({id,documentData:{_crewSignatureToken:'token',signIns:[]}});
const snapshot=(rows)=>({forEach:fn=>rows.forEach(([id,data])=>fn({id,data:()=>data}))});
function fixture(){
  const calls={reads:[],writes:[],audits:[],renders:0,warnings:[]};
  const list={innerHTML:'',dataset:{fieldFormMap:'[]'}};
  const sandbox={canUseLegacyFieldForm,currentUser:{uid:'A',displayName:'A'},auth:{currentUser:{uid:'A'}},employeeCenterAuthGeneration:1,
    currentProject:{id:'project'},currentProjectFieldForms:[],projectFieldFormsLoadGeneration:0,
    document:{getElementById:()=>list},db:{},collection:(_, ...p)=>p,doc:(_, ...p)=>p,
    query:(...v)=>v,orderBy:()=>null,serverTimestamp:()=> 'synthetic-time',
    getDocs:async()=>snapshot([]),
    getDoc:async path=>{calls.reads.push(path);return{exists:()=>true,id:'token',data:()=>({status:'Signed',projectId:'project',formId:'ordinary'})};},
    updateDoc:async(path,value)=>{calls.writes.push({path,value});},
    publicSafetySignedView:()=>({signIns:[{name:'Synthetic signer'}]}),
    logAuditEvent:async(...v)=>{calls.audits.push(v);},
    updateProjectFieldFormSummary:()=>{},updateProjectSafetyQuickCounts:()=>{},
    renderProjectFieldFormsList:()=>{calls.renders++;list.innerHTML='current forms';},
    console:{warn:(...v)=>calls.warnings.push(v)}};
  vm.createContext(sandbox);vm.runInContext(loader+signer,sandbox,{timeout:1000});
  return{sandbox,calls,list,change:kind=>{
    if(kind==='project')sandbox.currentProject={id:'other'};
    else if(kind==='signout'){sandbox.auth.currentUser=null;sandbox.currentUser=null;sandbox.employeeCenterAuthGeneration++;}
    else{sandbox.auth.currentUser={uid:'B'};sandbox.currentUser={uid:'B'};sandbox.employeeCenterAuthGeneration++;}
  }};
}

test('reserved IDs, every partial marker, malformed forms refuse before signature reads or writes',async()=>{
  const f=fixture();
  const blocked=[null,[],{},form(''),form('bad/path'),form('s_'+'a'.repeat(64))];
  for(const key of markers)for(const value of [null,false,'',{},'forged'])blocked.push({...form(),[key]:value});
  await f.sandbox.syncSignedSafetyRequestsForForms('project',blocked);
  assert.equal(f.calls.reads.length,0);assert.equal(f.calls.writes.length,0);assert.equal(f.calls.audits.length,0);
  const rules=fs.readFileSync(new URL('../firestore.linked-field.candidate.rules',import.meta.url),'utf8');
  const guard=rules.slice(rules.indexOf('function linkedFieldServerRecord('),rules.indexOf('match /projects/'));
  for(const key of markers)assert.ok(guard.includes("'"+key+"'"),key);
  assert.ok(guard.includes('^s_[0-9a-f]{64}$'));
});

test('ordinary crew signature sync remains exact-bound and audited; mismatched request cannot write',async()=>{
  const f=fixture(),ordinary=form();
  await f.sandbox.syncSignedSafetyRequestsForForms('project',[ordinary]);
  assert.deepEqual(Array.from(f.calls.writes[0].path),['projects','project','fieldForms','ordinary']);
  assert.equal(f.calls.writes[0].value.updatedBy,'A');assert.equal(f.calls.audits.length,1);
  assert.equal(ordinary.documentData.signIns.length,1);
  for(const mismatch of [{status:'Pending'},{projectId:'other'},{formId:'other'}]){
    const g=fixture();g.sandbox.getDoc=async()=>({exists:()=>true,data:()=>({status:'Signed',projectId:'project',formId:'ordinary',...mismatch})});
    await g.sandbox.syncSignedSafetyRequestsForForms('project',[form()]);assert.equal(g.calls.writes.length,0);
  }
});

test('actual crew sync and real signed projection preserve exact snapshot identities and token metadata without repeat writes',async()=>{
  const f=fixture(),ordinary=form();ordinary.documentData={topic:'Incident Reporting',notes:'Ordinary safety training',
    signIns:[{printName:'Existing'}],_crewSignatureToken:'token-a',_crewSignatureTokens:['token-a','token-b','token-a']};
  const original=JSON.stringify(ordinary.documentData);f.sandbox.publicSafetySignedView=publicSafetySignedView;
  f.sandbox.getDoc=async path=>{const token=path.at(-1);return{exists:()=>true,id:token,data:()=>({id:'forged-content-id',status:'Signed',projectId:'project',
    formId:'ordinary',signedBy:token==='token-a'?'Synthetic A':'Synthetic B',typedSignature:'Synthetic signature',signedAt:'2026-10-27T00:00:00.000Z'})};};
  await f.sandbox.syncSignedSafetyRequestsForForms('project',[ordinary]);
  assert.equal(f.calls.writes.length,2);assert.equal(f.calls.audits.length,2);
  assert.equal(ordinary.documentData.topic,'Incident Reporting');assert.equal(ordinary.documentData.notes,'Ordinary safety training');
  assert.deepEqual(ordinary.documentData.signIns.slice(1).map(row=>row.publicSafetySignatureId),['token-a','token-b']);
  assert.deepEqual(ordinary.documentData.signIns.slice(1).map(row=>row.printName),['Synthetic A','Synthetic B']);
  assert.deepEqual(Array.from(ordinary.documentData._crewSignatureTokens),['token-a','token-b']);assert.equal(ordinary.documentData._crewSignatureToken,'token-b');
  assert.equal(f.calls.writes[0].value.documentData.signIns.length,2);assert.ok(original.includes('Existing'));
  await f.sandbox.syncSignedSafetyRequestsForForms('project',[ordinary]);assert.equal(f.calls.writes.length,2);assert.equal(f.calls.audits.length,2);
});

test('actual loader uses snapshot ID, not content ID, before legacy signature destination selection',async()=>{
  for(const id of ['ordinary','s_'+'b'.repeat(64)]){
    const f=fixture();f.sandbox.getDocs=async()=>snapshot([[id,{...form('forged-other-id')}]]);
    await f.sandbox.loadProjectFieldForms('project');
    if(id==='ordinary')assert.equal(f.sandbox.currentProjectFieldForms[0].id,id);
    else assert.equal(f.sandbox.currentProjectFieldForms.length,0);
    assert.equal(f.calls.writes.length,id==='ordinary'?1:0);
    assert.equal(f.calls.renders,1);
  }
});

test('account, signout and project transitions during signature read prevent writes and audit',async()=>{
  for(const kind of ['account','signout','project','request']){
    const f=fixture(),pending=deferred(),entered=deferred();let active=true;
    f.sandbox.getDoc=()=>{entered.resolve();return pending.promise;};
    const run=f.sandbox.syncSignedSafetyRequestsForForms('project',[form()],()=>active);
    await entered.promise;if(kind==='request')active=false;else f.change(kind);
    pending.resolve({exists:()=>true,data:()=>({status:'Signed',projectId:'project',formId:'ordinary'})});
    await run;assert.equal(f.calls.writes.length,0,kind);assert.equal(f.calls.audits.length,0,kind);
  }
});

test('transition during in-flight write cannot mutate cached form or dispatch follow-up audit/read',async()=>{
  const f=fixture(),pending=deferred(),entered=deferred(),ordinary=form();
  ordinary.documentData._crewSignatureTokens=['token','second-token'];
  f.sandbox.updateDoc=()=>{entered.resolve();return pending.promise;};
  const run=f.sandbox.syncSignedSafetyRequestsForForms('project',[ordinary]);
  await entered.promise;f.change('account');pending.resolve();await run;
  assert.equal(ordinary.documentData.signIns.length,0);assert.equal(f.calls.audits.length,0);assert.equal(f.calls.reads.length,1);
  // Already-dispatched writes cannot be recalled; this is not a transaction/Auth atomicity claim.
});

test('Auth change while audit awaits prevents reading the next signature token',async()=>{
  const f=fixture(),pending=deferred(),entered=deferred(),ordinary=form();
  ordinary.documentData._crewSignatureTokens=['token','second-token'];
  f.sandbox.logAuditEvent=()=>{entered.resolve();return pending.promise;};
  const run=f.sandbox.syncSignedSafetyRequestsForForms('project',[ordinary]);
  await entered.promise;f.change('signout');pending.resolve();await run;
  assert.equal(f.calls.reads.length,1);assert.equal(f.calls.writes.length,1);
});

test('newer loader invalidates an older pending signature sync before its write and publication',async()=>{
  const f=fixture(),pending=deferred(),entered=deferred();
  f.sandbox.getDocs=async()=>snapshot([['ordinary',form()]]);
  f.sandbox.getDoc=()=>{entered.resolve();return pending.promise;};
  const old=f.sandbox.loadProjectFieldForms('project');await entered.promise;
  f.sandbox.getDocs=async()=>snapshot([['newer',{documentData:{notes:'newer'}}]]);
  await f.sandbox.loadProjectFieldForms('project');
  pending.resolve({exists:()=>true,data:()=>({status:'Signed',projectId:'project',formId:'ordinary'})});
  await old;assert.equal(f.calls.writes.length,0);assert.equal(f.calls.audits.length,0);
  assert.equal(f.sandbox.currentProjectFieldForms[0].id,'newer');assert.equal(f.calls.renders,1);
});

test('stale loader success/failure cannot publish, sync or overwrite newer account/project content',async()=>{
  for(const kind of ['account','signout','project','newer-load'])for(const failure of [false,true]){
    const f=fixture(),pending=deferred(),entered=deferred();
    f.sandbox.getDocs=()=>{entered.resolve();return pending.promise;};
    const run=f.sandbox.loadProjectFieldForms('project');await entered.promise;
    if(kind==='newer-load'){
      f.sandbox.getDocs=async()=>snapshot([['newer',{documentData:{notes:'newer'}}]]);
      await f.sandbox.loadProjectFieldForms('project');
    }else f.change(kind);
    const rows=f.sandbox.currentProjectFieldForms,html=f.list.innerHTML;
    if(failure)pending.reject(Error('SENSITIVE_ERROR'));else pending.resolve(snapshot([['ordinary',form()]]));
    await run;assert.equal(f.sandbox.currentProjectFieldForms,rows);assert.equal(f.list.innerHTML,html);
    assert.equal(f.calls.reads.length,0);assert.equal(f.calls.writes.length,0);assert.equal(f.calls.warnings.length,0);
  }
});

test('current loader failure clears cached record map and emits fixed-only failure',async()=>{
  const f=fixture();f.sandbox.currentProjectFieldForms=[form()];f.list.dataset.fieldFormMap='PRIVATE';
  f.sandbox.getDocs=async()=>{throw Error('SENSITIVE_ERROR');};await f.sandbox.loadProjectFieldForms('project');
  assert.equal(f.sandbox.currentProjectFieldForms.length,0);assert.equal(f.list.dataset.fieldFormMap,'[]');
  assert.match(f.list.innerHTML,/Could not load submitted field forms/);
  assert.deepEqual(f.calls.warnings,[['Could not load submitted field forms.']]);
});
