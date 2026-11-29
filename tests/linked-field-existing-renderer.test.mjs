import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {historyFixture} from './linked-field-history-fixture.mjs';
const require=createRequire(import.meta.url);
const {createLinkedFieldHistoryPolicy}=require('../functions/linked-field-history-policy');
const raw=fs.readFileSync(new URL('../projects.html',import.meta.url));
const html=raw.toString('utf8');
// Preservation is relative to the captured current page; historical qualification
// belongs to its receipt, not a permanent pin to unrelated user edits.
const capturedPageSha=createHash('sha256').update(raw).digest('hex');
const assertPageUnchanged=()=>assert.equal(createHash('sha256').update(fs.readFileSync(new URL('../projects.html',import.meta.url))).digest('hex'),capturedPageSha);
const forms=Object.keys(JSON.parse(fs.readFileSync(new URL('../functions/linked-field-form-catalog.json',import.meta.url),'utf8')).forms);
function definition(name,next){
  const start=html.indexOf('  function '+name+'('), end=html.indexOf('  function '+next+'(',start+1);
  assert.ok(start>=0 && end>start);assert.equal(html.indexOf('  function '+name+'(',start+1),-1);
  return html.slice(start,end).trim();
}
function renderer(form){
  assertPageUnchanged();let closes=0;
  const grid={innerHTML:''}, modal={querySelector:selector=>selector==='h3'?{textContent:''}:{style:{}},classList:{add:value=>assert.equal(value,'open')}};
  const context=vm.createContext({document:{getElementById:id=>{
    if(id==='modal-report-detail')return modal;if(id==='report-detail-grid')return grid;
    throw new Error('UNEXPECTED_DOM_LOOKUP');
  }},
    // Observe only the cleanup call boundary. Real payroll rendering is tested separately.
    closeProtectedPayrollReview:()=>{closes++;assert.equal(grid.innerHTML,'');},
    findProjectFieldForm:id=>{assert.equal(closes,1,'Payroll closes before ordinary record lookup');assert.equal(id,'synthetic-form');return form;},currentProject:{name:'Synthetic fallback'},formatDate:()=> 'Synthetic date'});
  // Extract actual definitions only: never evaluate the page, SDK imports or handlers.
  const format=fs.readFileSync(new URL('../assets/js/utils/format.js',import.meta.url),'utf8');
  const end=format.indexOf('export function safeFileUrl(');assert.ok(end>0);
  vm.runInContext(format.slice(0,end).replace(/^export /,''),context,{timeout:200});
  vm.runInContext(definition('prettyFieldLabel','dailySafetySheetDetailHTML'),context,{timeout:200});
  vm.runInContext(definition('openFieldFormDetail','editFieldFormDailySafety'),context,{timeout:200});
  vm.runInContext("openFieldFormDetail('synthetic-form')",context,{timeout:200});
  assert.equal(closes,1);assertPageUnchanged();
  return grid.innerHTML;
}

test('actual existing generic detail renderer escapes metadata and content for all eight linked field forms',()=>{
  // Preserve the exact currently user-modified page; this test does not edit it.
  assertPageUnchanged();
  assert.equal(forms.length,8);
  const attack='<img src=x onerror="alert(1)"><script>alert(2)</script>&"\'';
  for(const formKey of forms){
    const output=renderer({id:'synthetic-form',formKey,formTitle:attack,projectName:attack,jobNumber:attack,
      submittedByName:attack,localSubmittedAt:'synthetic',documentData:{notes:attack}});
    assert.ok(output.includes('&lt;img src=x onerror=&quot;alert(1)&quot;&gt;'));
    assert.ok(output.includes('&lt;script&gt;alert(2)&lt;/script&gt;&amp;&quot;'));
    assert.ok(output.includes(formKey));assert.ok(output.includes('Notes'));
    assert.doesNotMatch(output,/<(?:img|script)\b/i);
    assert.doesNotMatch(output,/<[^>]+\bonerror\s*=/i);
    assert.equal((output.match(/&lt;script&gt;/g)||[]).length,5); // four metadata values + notes
  }
});

test('actual generic detail renderer escapes hostile field labels and preserves text rather than interpreting markup',()=>{
  const key='<svg/onload=alert(1)>', text='</div><iframe src="javascript:alert(2)"></iframe>';
  const output=renderer({id:'synthetic-form',formKey:forms[0],formTitle:'Synthetic',documentData:{[key]:text}});
  assert.doesNotMatch(output,/<(?:svg|iframe)\b/i);
  assert.ok(output.includes('&lt;/div&gt;&lt;iframe src=&quot;javascript:alert(2)&quot;&gt;&lt;/iframe&gt;'));
  assert.ok(output.includes('&lt;Svg/Onload=Alert(1)&gt;'));
  assert.doesNotMatch(output,/onclick=/i);
});

test('authorized new server-record content projects into unchanged actual detail renderer without incident or internal-data leakage',()=>{
  const read=createLinkedFieldHistoryPolicy({readTimestamp:x=>({...x})});
  const attack='<img src=x onerror="alert(1)"><script>alert(2)</script>&"';
  for(const key of ['incident-report','harness-checklist']){
    const input=historyFixture(key);input.record.payload[key==='incident-report'?'incident_description':'inspector_name']=attack;
    const decision=read(input);assert.equal(decision.allowed,true);
    const output=renderer(decision.view);
    assert.ok(output.includes('&lt;img src=x onerror=&quot;alert(1)&quot;&gt;'));
    assert.doesNotMatch(output,/<(?:img|script)\b/i);
    for(const text of ['employeeIdentityLinks','operationId','requestFingerprint','reviewerDecision'])assert.ok(!output.includes(text));
  }
  const peer=read(historyFixture('incident-report','auth-2'));
  assert.deepEqual(peer,{allowed:false,code:'LINKED_FIELD_READ_DENIED'});assert.ok(!Object.hasOwn(peer,'view'));
  assertPageUnchanged();
});
