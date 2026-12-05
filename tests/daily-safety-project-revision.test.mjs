import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const source=fs.readFileSync(new URL('../assets/js/daily-safety-project-revision.js',import.meta.url),'utf8');
const {createDailySafetyProjectRevision:create}=new Function(source.replace(/export (const|function) /g,'$1 ')+';return {createDailySafetyProjectRevision};')();
const freshController=()=>new Function(fs.readFileSync(new URL('../assets/js/daily-safety-project-revision.js',import.meta.url),'utf8').replace(/export (const|function) /g,'$1 ')+';return createDailySafetyProjectRevision;')();
const storeSource=fs.readFileSync(new URL('../assets/js/daily-safety-revision-recovery-store.js',import.meta.url),'utf8');
const createStore=new Function(storeSource.replace(/export (const|function) /g,'$1 ')+';return createDailySafetyRevisionRecoveryStore;')();
const fingerprint='a'.repeat(64),revisionId='r_'+'b'.repeat(64),revisionFingerprint='c'.repeat(64);
const deferred=()=>{let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});return {promise,resolve,reject};};
function harness(){
  const auth={currentUser:{uid:'foreman-1'}},calls=[],baseViews=[],selections=[];let callback,mode='enabled',keyCalls=0,context={actorUid:'foreman-1',projectId:'project-1',authGeneration:1,projectGeneration:1};
  let intercept=null;
  const base=()=>({proposalOnly:true,requiresFreshSignoff:true,parentId:'original-1',projectId:'project-1',formKey:'daily-safety-meeting',parentFingerprint:fingerprint,
    documentData:{notes:'Old',supervisor_signature:'',supervisor_date:'',signIns:[{row:0,printName:'Crew',signature:''}]}});
  const options={app:{options:{projectId:'pal-safety-hub-staging'}},auth,
    onAuthStateChanged:(_auth,fn)=>{callback=fn;fn(auth.currentUser);return ()=>true;},
    getFunctions:()=>({}),httpsCallable:(_functions,name)=>async body=>{calls.push({name,body});
      if(intercept){const value=await intercept(name,body);if(value!==undefined)return value;}
      if(name==='getDailySafetyRevisionBaseV1')return {data:base()};
      if(name==='getMyDailySafetySignoffV1')return {data:{status:'ready-for-signoff',projectId:body.projectId,revisionId:body.revisionId,slotId:'supervisor',revisionFingerprint,formKey:'daily-safety-meeting',documentData:base().documentData}};
      return {data:{status:'awaiting-fresh-signoff',revisionId,correlationId:body.correlationId}};
    },readActivationMode:()=>mode,readContext:()=>({...context}),readOperationIds:()=>{keyCalls++;return {correlationId:'correlation-key-0001',idempotencyKey:'idempotency-key-0001'};},
    clear:guard=>guard(),renderBase:(b,guard)=>{if(!guard())return false;baseViews.push(b);return true;},onRevision:(s,guard)=>{if(!guard())return false;selections.push(s);return true;}};
  return {options,calls,baseViews,selections,base,keys:()=>keyCalls,setMode:value=>mode=value,intercept:fn=>intercept=fn,
    context:patch=>Object.assign(context,patch),authChange:uid=>{auth.currentUser=uid?{uid}:null;context.actorUid=uid;context.authGeneration++;callback(auth.currentUser);}};
}
test('original base, changed content, authoritative revision and own signoff fingerprint connect without original mutation',async()=>{
  const h=harness(),w=create(h.options);assert.equal(w.selectOriginal('original-1'),true);
  assert.equal((await w.loadBase()).status,'base-ready');const changes={notes:'Changed'};
  assert.equal((await w.create(changes)).status,'awaiting-fresh-signoff');changes.notes='Mutated after dispatch';
  assert.deepEqual(h.calls.map(c=>c.name),['getDailySafetyRevisionBaseV1','createDailySafetyRevisionV1','getMyDailySafetySignoffV1']);
  assert.equal(h.calls[1].body.expectedParentFingerprint,fingerprint);assert.equal(h.calls[1].body.changes.notes,'Changed');
  assert.deepEqual(h.selections,[{projectId:'project-1',revisionId,expectedRevisionFingerprint:revisionFingerprint,slotId:'supervisor'}]);
  assert.equal((await w.create({notes:'again'})).status,'needs-verification');assert.equal(h.keys(),1);w.close();
});
test('lost create acknowledgement retains exact request through project reselection and only reconciles explicitly',async()=>{
  const h=harness(),w=create(h.options);w.selectOriginal('original-1');await w.loadBase();
  h.intercept(name=>{if(name==='createDailySafetyRevisionV1')throw Error('ack lost');});
  assert.equal((await w.create({notes:'Changed'})).status,'needs-verification');const request=h.calls.at(-1).body;
  h.context({projectId:'project-2',projectGeneration:2});w.selectOriginal('original-2');assert.equal(w.state().pending,false);
  h.context({projectId:'project-1',projectGeneration:3});w.selectOriginal('original-1');assert.equal(w.state().pending,true);
  assert.equal((await w.loadBase()).status,'needs-verification');assert.equal((await w.create({notes:'Again'})).status,'needs-verification');
  h.intercept(null);assert.equal((await w.confirm()).status,'awaiting-fresh-signoff');
  assert.equal(h.calls.filter(c=>c.name==='createDailySafetyRevisionV1').length,1);assert.equal(h.calls.find(c=>c.name==='reconcileDailySafetyRevisionV1').body,request);assert.equal(h.keys(),1);w.close();
});
test('same Auth/App panel recreation preserves uncertain request and rejects a concurrent owner',async()=>{
  const h=harness();let w=create(h.options);assert.throws(()=>create(h.options));w.selectOriginal('original-1');await w.loadBase();
  h.intercept(name=>{if(name==='createDailySafetyRevisionV1')throw Error('lost');});
  await w.create({notes:'Changed'});const request=h.calls.at(-1).body;assert.equal(w.close(),true);
  w=create(h.options);w.selectOriginal('original-1');assert.equal(w.state().pending,true);
  assert.equal((await w.create({notes:'Again'})).status,'needs-verification');h.intercept(null);
  assert.equal((await w.confirm()).status,'awaiting-fresh-signoff');assert.equal(h.calls.find(c=>c.name==='reconcileDailySafetyRevisionV1').body,request);
  assert.equal(h.calls.filter(c=>c.name==='createDailySafetyRevisionV1').length,1);w.close();
});
test('reselection during key capture cannot allocate a competing operation',async()=>{
  const h=harness(),d=deferred();h.options.readOperationIds=()=>d.promise;const w=create(h.options);w.selectOriginal('original-1');await w.loadBase();
  const first=w.create({notes:'Changed'});w.selectOriginal('original-1');
  assert.equal((await w.create({notes:'Second'})).status,'needs-verification');assert.equal((await w.confirm()).status,'busy');
  d.resolve({correlationId:'correlation-key-0001',idempotencyKey:'idempotency-key-0001'});
  assert.equal((await first).status,'ignored');assert.equal(h.calls.filter(c=>c.name==='createDailySafetyRevisionV1').length,0);assert.equal(w.state().pending,false);w.close();
});
test('late original base cannot render after A-B-A generation change',async()=>{
  const h=harness(),d=deferred(),w=create(h.options);w.selectOriginal('original-1');
  h.intercept(name=>name==='getDailySafetyRevisionBaseV1'?d.promise:undefined);const loading=w.loadBase();
  h.context({projectGeneration:3});d.resolve({data:h.base()});assert.equal((await loading).status,'ignored');assert.equal(h.baseViews.length,0);w.close();
});
test('unsigned response and editable fields fail closed without signature or roster copies',async()=>{
  const h=harness(),w=create(h.options);w.selectOriginal('original-1');
  h.intercept(name=>{if(name==='getDailySafetyRevisionBaseV1'){const b=h.base();b.documentData.supervisor_signature='old signature';return {data:b};}});
  assert.equal((await w.loadBase()).status,'denied');assert.equal(h.baseViews.length,0);h.intercept(null);await w.loadBase();
  assert.equal((await w.create({supervisor_signature:'signature'})).status,'denied');assert.equal((await w.create({signIns:[]})).status,'denied');
  assert.equal(h.calls.filter(c=>c.name==='createDailySafetyRevisionV1').length,0);assert.equal(h.keys(),0);w.close();
});
test('disabled construction never binds Auth or SDK and authorization change blocks late key delivery',async()=>{
  const h=harness();h.setMode('disabled');let authBinds=0;h.options.onAuthStateChanged=()=>{authBinds++;};assert.throws(()=>create(h.options));assert.equal(authBinds,0);assert.equal(h.calls.length,0);
  const k=harness(),d=deferred();k.options.readOperationIds=()=>d.promise;const w=create(k.options);w.selectOriginal('original-1');await w.loadBase();
  const creating=w.create({notes:'Change'});k.authChange('other-user');d.resolve({correlationId:'correlation-key-0001',idempotencyKey:'idempotency-key-0001'});
  assert.equal((await creating).status,'ignored');assert.equal(k.calls.filter(c=>c.name==='createDailySafetyRevisionV1').length,0);w.close();
});
test('validated create and unavailable own signoff are distinguished and never trigger another create',async()=>{
  const h=harness(),w=create(h.options);w.selectOriginal('original-1');await w.loadBase();
  h.intercept(name=>{if(name==='getMyDailySafetySignoffV1')throw Error('not current signer');});
  assert.equal((await w.create({notes:'Change'})).status,'revision-created-signoff-unavailable');assert.equal(w.state().pending,true);
  h.intercept(name=>name==='getMyDailySafetySignoffV1'?{data:{status:'held-unresolved-signer'}}:undefined);
  assert.equal((await w.confirm()).status,'held-unresolved-signer');assert.equal(h.selections.length,0);
  assert.equal(h.calls.filter(c=>c.name==='createDailySafetyRevisionV1').length,1);w.close();
});
test('busy double click and close during committed response cannot deliver stale selection',async()=>{
  const h=harness(),d=deferred(),w=create(h.options);w.selectOriginal('original-1');await w.loadBase();
  h.intercept(name=>name==='createDailySafetyRevisionV1'?d.promise:undefined);const creating=w.create({notes:'Change'});
  await Promise.resolve();assert.equal((await w.create({notes:'Again'})).status,'busy');w.close();
  d.resolve({data:{status:'awaiting-fresh-signoff',revisionId,correlationId:'correlation-key-0001'}});
  assert.equal((await creating).status,'ignored');assert.equal(h.selections.length,0);assert.equal(h.calls.filter(c=>c.name==='getMyDailySafetySignoffV1').length,0);
});
test('reload descriptor confirms via fixed own-operation route without changed content or resend',async()=>{
  const h=harness(),values=new Map(),storage={getItem:k=>values.get(k)??null,setItem:(k,v)=>values.set(k,v)};
  h.options.authoringRecoveryStore=createStore({storage});let w=freshController()(h.options);w.selectOriginal('original-1');await w.loadBase();
  h.intercept(name=>{if(name==='createDailySafetyRevisionV1')throw Error('lost ack');});
  assert.equal((await w.create({notes:'Private changed text'})).status,'needs-verification');assert.equal(values.size,1);
  assert.equal([...values.values()][0].includes('Private changed text'),false);w.close();h.intercept(null);
  w=freshController()(h.options);assert.equal(w.selectOriginal('original-1'),true);assert.equal(w.state().pending,true);
  assert.equal((await w.loadBase()).status,'needs-verification');assert.equal((await w.create({notes:'again'})).status,'needs-verification');
  assert.equal((await w.confirm()).status,'awaiting-fresh-signoff');const recovery=h.calls.find(c=>c.name==='recoverMyDailySafetyRevisionV1');
  assert.deepEqual(Object.keys(recovery.body),['projectId','parentId','expectedParentFingerprint','correlationId','idempotencyKey']);
  assert.equal(h.calls.filter(c=>c.name==='createDailySafetyRevisionV1').length,1);assert.equal(h.keys(),1);w.close();
});
test('same-session exact request preferred and absent store cannot clear in-memory uncertainty',async()=>{
  const h=harness(),values=new Map(),storage={getItem:k=>values.get(k)??null,setItem:(k,v)=>values.set(k,v)};h.options.authoringRecoveryStore=createStore({storage});
  let w=create(h.options);w.selectOriginal('original-1');await w.loadBase();await w.create({notes:'Changed'});w.close();
  delete h.options.authoringRecoveryStore;w=create(h.options);w.selectOriginal('original-1');assert.equal(w.state().pending,true);
  assert.equal((await w.create({notes:'again'})).status,'needs-verification');await w.confirm();
  assert.ok(h.calls.some(c=>c.name==='reconcileDailySafetyRevisionV1'));assert.equal(h.calls.some(c=>c.name==='recoverMyDailySafetyRevisionV1'),false);w.close();
});
test('storage faults before capture or after reserve prevent write dispatch',async()=>{
  const h=harness();let fault=false;const storage={getItem:()=>{if(fault)throw Error('storage');return null;},setItem:()=>{throw Error('write');}};
  h.options.authoringRecoveryStore=createStore({storage});const w=create(h.options);w.selectOriginal('original-1');await w.loadBase();fault=true;
  assert.equal(w.state().status,'denied');assert.equal((await w.create({notes:'Changed'})).status,'denied');assert.equal(h.keys(),0);fault=false;
  assert.equal((await w.create({notes:'Changed'})).status,'denied');assert.equal(h.calls.filter(c=>c.name==='createDailySafetyRevisionV1').length,0);w.close();
});
test('tampered or account-mismatched descriptor never dispatches own recovery or creates replacement',async()=>{
  const h=harness();h.options.authoringRecoveryStore={read:()=>({schemaVersion:'daily-safety-revision-pending-v1',actorUid:'other',projectId:'project-1',parentId:'original-1',expectedParentFingerprint:fingerprint,correlationId:'correlation-key-0001',idempotencyKey:'idempotency-key-0001'}),reserve:()=>{throw Error('must not reserve');}};
  const w=create(h.options);assert.equal(w.selectOriginal('original-1'),false);assert.equal((await w.confirm()).status,'denied');assert.equal((await w.create({notes:'Changed'})).status,'denied');assert.equal(h.calls.length,0);w.close();
});
test('retained request rejects replaced or removed durable locator in state, confirm and create',async()=>{
  const h=harness(),values=new Map(),storage={getItem:k=>values.get(k)??null,setItem:(k,v)=>values.set(k,v)};
  h.options.authoringRecoveryStore=createStore({storage});const w=create(h.options);w.selectOriginal('original-1');await w.loadBase();
  h.intercept(name=>{if(name==='createDailySafetyRevisionV1')throw Error('lost ack');});await w.create({notes:'Changed'});
  const [key,original]=[...values.entries()][0],calls=h.calls.length,keys=h.keys();
  for(const update of [d=>({...d,expectedParentFingerprint:'d'.repeat(64)}),d=>({...d,correlationId:'other-correlation-0001'}),d=>({...d,idempotencyKey:'other-idempotency-0001'}),()=>null]){
    const changed=update(JSON.parse(original));if(changed===null)values.delete(key);else values.set(key,JSON.stringify(changed));
    assert.equal(w.state().status,'denied');assert.equal((await w.confirm()).status,'denied');assert.equal((await w.create({notes:'Again'})).status,'denied');
    assert.equal(h.calls.length,calls);assert.equal(h.keys(),keys);
  }
  values.set(key,original);assert.equal(w.state().pending,true);w.close();
});
