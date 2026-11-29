// Actual generated handler bodies with synthetic ports. No SDK or rules engine.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {buildLegacyIncidentCandidates,INPUTS,sha} from '../tools/package8-legacy-incident-candidate.mjs';
import {canUseLegacyFieldForm} from '../assets/js/legacy-field-form-boundary.js';
const candidate=buildLegacyIncidentCandidates();
const plain={formKey:'harness-checklist',formTitle:'Harness Inspection',documentData:{notes:'ordinary'}};
const aliases=['incident-report','Near Miss / Incident Report','Incident / Near-Miss Form','near_miss_report','Accident / Incident Report','accident-report'];
const blocked=[...aliases.flatMap(value=>['formKey','sourcePageId','formTitle'].map(key=>({...plain,[key]:value}))),
  ...['schemaVersion','operationId','requestFingerprint','binding','completion','payload','attestation'].map(key=>({...plain,[key]:null})),
  {...plain,id:'s_'+'a'.repeat(64)},...['formKey','sourcePageId','formTitle'].map(key=>({...plain,[key]:false}))];
function policy(){const c={module:{exports:{}}};vm.runInNewContext(candidate.policy,c,{timeout:1000});return c.module.exports.canUseLegacyFieldForm;}
const guard=policy();
const slice=(start,end)=>{const a=candidate.backend.indexOf(start),b=candidate.backend.indexOf(end,a+start.length);assert.ok(a>=0&&b>a);return candidate.backend.slice(a,b);};
class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
const cleanText=(v,max)=>String(v||'').trim().slice(0,max);
function handlers(extra){
  const c={exports:{},onCall:(_options,fn)=>fn,HttpsError,canUseLegacyFieldForm:guard,cleanText,cleanEmail:v=>String(v||'').toLowerCase(),...extra};
  vm.createContext(c);vm.runInContext(slice('exports.getMyEmployeeCenter =','exports.updateTextDeliveryStatus ='),c,{timeout:1000});return c.exports;
}

test('in-memory candidates parse and retain every frozen input byte; no source/config/main adoption',()=>{
  new vm.Script(candidate.backend);new vm.Script(candidate.policy);
  for(const [name,pin] of Object.entries(INPUTS))assert.equal(sha(fs.readFileSync(new URL('../'+name,import.meta.url))),pin);
  for(const file of ['firebase.json','firebase.staging.backend.json','firebase.employee-link.staging.json','functions/package.json']){
    assert.doesNotMatch(fs.readFileSync(new URL('../'+file,import.meta.url),'utf8'),/legacy-incident-candidate|legacy-field-form-boundary/);
  }
  assert.equal(candidate.state,'IN_MEMORY_UNADOPTED_CANDIDATES_NO_RULES_COMPILER_SDK_OR_RUNTIME_CREDIT');
  for(const key of ['backend','policy','rules'])assert.equal(candidate.hashes[key],sha(candidate[key]));
});

test('source-byte drift at any frozen input refuses candidate creation',()=>{
  for(const changed of Object.keys(INPUTS))assert.throws(()=>buildLegacyIncidentCandidates(name=>{
    const b=fs.readFileSync(new URL('../'+name,import.meta.url));return name===changed?Buffer.concat([b,Buffer.from('\n')]):b;
  }),{message:'CANDIDATE_SOURCE_HASH'});
});

test('backend candidate changes only the two reviewed legacy exports and one new policy import',()=>{
  const frozen=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8').replaceAll('\r\n','\n');
  const start='exports.getMyEmployeeCenter =',end='exports.updateTextDeliveryStatus =';
  const a=candidate.backend.indexOf(start),b=candidate.backend.indexOf(end,a);
  const x=frozen.indexOf(start),y=frozen.indexOf(end,x);
  assert.ok(a>=0&&b>a&&x>=0&&y>x);
  const restored=candidate.backend.slice(0,a).replace("const {canUseLegacyFieldForm}=require('./legacy-field-form-boundary');\n",'')
    +frozen.slice(x,y)+candidate.backend.slice(b);
  assert.equal(restored,frozen);
  assert.equal(candidate.backend.split("require('./legacy-field-form-boundary')").length,2);
});

test('generated server policy is the same reviewed browser classifier, with ordinary forms preserved',()=>{
  for(const row of [...blocked,plain,{formKey:'daily-safety-meeting',formTitle:'Daily Safety Meeting',documentData:{topic:'Incident Reporting'}},null,[],{}]){
    assert.equal(guard(row),canUseLegacyFieldForm(row));
  }
  for(const row of blocked)assert.equal(guard(row),false);
  assert.equal(guard(plain),true);
});

test('actual rule regex matches alias normalization; existing/proposed guards precede Office overrides on both collections',()=>{
  const regex=new RegExp(candidate.pattern);
  for(const value of aliases)for(const variant of [value,value.toUpperCase(),value.split('').join('!')])assert.equal(regex.test(variant),true,variant);
  for(const value of ['Harness Inspection','Daily Safety Meeting','Incident Reporting','weekly-toolbox-talk','daily-payroll','JHA'])assert.equal(regex.test(value),false,value);
  assert.ok(candidate.rules.includes("return !(value is string) || value.matches('"+candidate.pattern+"');"));
  for(const key of ['formKey','sourcePageId','formTitle'])assert.ok(candidate.rules.includes("data.keys().hasAny(['"+key+"']) && legacyIncidentKind(data."+key+")"));
  for(const [name,id] of [['fieldForms','formId'],['reports','reportId']]){
    const block=candidate.rules.slice(candidate.rules.indexOf('match /'+name+'/'),candidate.rules.indexOf('\n    }',candidate.rules.indexOf('match /'+name+'/')));
    assert.ok(block.includes('allow read: if !linkedFieldServerRecord('+id+', resource.data)'));
    assert.ok(block.includes('allow create: if !linkedFieldServerRecord('+id+', request.resource.data)'));
    assert.match(block,new RegExp('allow update: if !linkedFieldServerRecord\\('+id+', resource.data\\)\\s*&& !linkedFieldServerRecord\\('+id+', request.resource.data\\)'));
    assert.ok(block.indexOf('isOffice()')>block.indexOf('&& !linkedFieldServerRecord('+id+', request.resource.data)'));
  }
  assert.ok(candidate.rules.includes("return legacyIncidentRecord(data) || formId.matches('^s_[0-9a-f]{64}$')"));
  // Regex/source topology checks are NOT a Firestore compiler/evaluator pass.
});

test('actual candidate submission denies blocked kinds before profile/project/provider access, Auth denial remains first',async()=>{
  let calls=0;const forbidden=()=>{calls++;throw Error('UNEXPECTED_PROVIDER');};
  const h=handlers({requireVerifiedActiveProfile:forbidden,db:{collection:forbidden}});
  for(const row of blocked)await assert.rejects(h.submitEmployeeFieldForm({auth:{uid:'A'},data:row}),e=>e.code==='failed-precondition'&&e.message==='Incident submission requires the secure incident workflow.');
  await assert.rejects(h.submitEmployeeFieldForm({data:blocked[0]}),e=>e.code==='unauthenticated');
  assert.equal(calls,0);
});

test('actual candidate ordinary submission retains all seven allowed inspections and original project/write behavior',async()=>{
  const writes=[];let verified=0;
  const projectDoc={id:'p',data:()=>({name:'Project',jobNumber:'42'}),ref:{collection:()=>({add:async row=>{writes.push(row);return{id:'saved'};}})}};
  const chain={where:()=>chain,limit:()=>chain,get:async()=>({empty:false,docs:[projectDoc]})};
  const h=handlers({requireVerifiedActiveProfile:async()=>{verified++;return{name:'Synthetic'};},db:{collection:()=>chain},admin:{firestore:{FieldValue:{serverTimestamp:()=> 'time'}}}});
  for(const key of ['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist']){
    const result=await h.submitEmployeeFieldForm({auth:{uid:'A',token:{}},data:{...plain,formKey:key,projectName:'Project'}});
    assert.equal(result.ok,true);assert.equal(result.id,'saved');assert.equal(writes.at(-1).formKey,key);
    assert.equal(writes.at(-1).documentData.notes,'ordinary');
  }
  assert.equal(writes.length,7);assert.equal(verified,7);
});

test('actual candidate My PAL filters both history paths before serialization and blocked fallback project reads',async()=>{
  let serialized=0;const projectReads=[];
  const secret={toJSON(){serialized++;throw Error('PRIVATE_MUST_NOT_SERIALIZE');}};
  const make=(id,row)=>({id,data:()=>row,ref:{parent:{parent:{id:'group-project',get:async()=>{projectReads.push(id);return{data:()=>({name:'Project'})};}}}}});
  const badDocs=blocked.map((row,i)=>make(row.id||'blocked-'+i,{...row,documentData:secret}));
  const projectForms=[make('ordinary-A',plain),...badDocs];
  const groupForms=[make('ordinary-B',plain),...badDocs];
  const query=docs=>{const q={where:()=>q,limit:()=>q,get:async()=>({empty:docs.length===0,docs})};return q;};
  const projectQuery=query([{id:'project',data:()=>({name:'Project'})}]);
  projectQuery.doc=()=>({collection:()=>query(projectForms)});
  const h=handlers({requireVerifiedActiveProfile:async()=>({name:'Synthetic'}),db:{collection:name=>name==='projects'?projectQuery:query([]),collectionGroup:()=>query(groupForms)}});
  const result=await h.getMyEmployeeCenter({auth:{uid:'A',token:{}}});
  assert.equal(result.history.length,2);assert.deepEqual(Array.from(result.history,x=>x.id).sort(),['ordinary-A','ordinary-B']);
  assert.equal(serialized,0);assert.deepEqual(projectReads,['ordinary-B']);assert.doesNotMatch(JSON.stringify(result),/blocked|PRIVATE/);
});
