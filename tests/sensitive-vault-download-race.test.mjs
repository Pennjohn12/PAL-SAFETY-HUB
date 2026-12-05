import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const start=source.indexOf('  function invalidateSensitiveVaultDownload()'),end=source.indexOf('  async function requestSensitiveFalsePositiveReview(',start);
assert.ok(start>=0&&end>start);
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};
function fixture(){
  const pending=[],opened=[],messages=[],logs=[];let intake='intake-1',open=true,queues=0;
  const c=vm.createContext({currentUser:{uid:'reviewer-1'},auth:{currentUser:{uid:'reviewer-1'}},employeeCenterAuthGeneration:0,
    requireSensitiveVaultPurpose:()=> 'Synthetic identity verification',currentReviewIntake:()=>({id:intake}),isOfficeRole:()=>true,
    document:{getElementById:id=>id==='modal-newhire-review'?{classList:{contains:()=>open}}:id==='sensitive-vault-purpose'?{value:'Synthetic identity verification'}:null},
    requestSensitiveIntakeDownloadV1Callable:body=>{const wait=deferred();pending.push({body:JSON.parse(JSON.stringify(body)),...wait});return wait.promise;},
    window:{open:(...args)=>{opened.push(args);return {};}},toast:s=>messages.push(s),loadSensitiveApprovalQueue:()=>queues++,console:{error:(...args)=>logs.push(args)}});
  vm.runInContext('let sensitiveVaultDownloadGeneration=0,selectedSensitiveVaultDownload=null;\n'+source.slice(start,end),c);
  return {c,pending,opened,messages,logs,queues:()=>queues,request:path=>c.requestSensitiveVaultDownload(encodeURIComponent(path)),account:uid=>{c.currentUser=uid?{uid}:null;c.auth.currentUser=uid?{uid}:null;c.employeeCenterAuthGeneration++;},intake:id=>{intake=id;c.invalidateSensitiveVaultDownload();},close:()=>{open=false;c.invalidateSensitiveVaultDownload();}};
}
const authorized=url=>({data:{status:'authorized',url}});
test('actual protected-download handler opens only the matching explicit authorization with existing purpose and server selector',async()=>{
  const p=fixture(),request=p.request('private/synthetic-a.pdf');assert.equal(p.opened.length,0);
  assert.deepEqual(p.pending[0].body,{intakeId:'intake-1',path:'private/synthetic-a.pdf',purpose:'Synthetic identity verification'});
  p.pending[0].resolve(authorized('https://storage.googleapis.com/synthetic-a'));await request;
  assert.deepEqual(p.opened,[['https://storage.googleapis.com/synthetic-a','_blank','noopener']]);assert.equal(p.logs.length,0);assert.equal(p.pending.length,1);
});
test('account switch logout A-B-A and silent Auth drift discard old authorized downloads without retry',async()=>{
  for(const transition of [p=>p.account('reviewer-2'),p=>p.account(null),p=>{p.account('reviewer-2');p.account('reviewer-1');},p=>{p.c.auth.currentUser={uid:'reviewer-2'};}]){
    const p=fixture(),request=p.request('private/a.pdf');transition(p);p.pending[0].resolve(authorized('https://storage.googleapis.com/PRIVATE-old'));await request;
    assert.equal(p.opened.length,0);assert.equal(p.pending.length,1);assert.equal(p.messages.length,0);
  }
});
test('file switch including A-B-A preserves only the newest response and rejects older success or failure',async()=>{
  for(const fail of [false,true]){const p=fixture(),a=p.request('private/a.pdf'),b=p.request('private/b.pdf'),again=p.request('private/a.pdf');
    p.pending[2].resolve(authorized('https://storage.googleapis.com/new-a'));await again;
    p.pending[1].resolve(authorized('https://storage.googleapis.com/old-b'));await b;
    fail?p.pending[0].reject(Error('PRIVATE old provider')):p.pending[0].resolve(authorized('https://storage.googleapis.com/old-a'));await a;
    assert.deepEqual(p.opened,[['https://storage.googleapis.com/new-a','_blank','noopener']]);assert.equal(p.messages.length,0);assert.equal(p.logs.length,0);
  }
});
test('intake switch returning to the same intake and modal closure invalidate outstanding authorization',async()=>{
  for(const transition of [p=>{p.intake('intake-2');p.intake('intake-1');},p=>p.close()]){
    const p=fixture(),request=p.request('private/a.pdf');transition(p);p.pending[0].resolve(authorized('https://storage.googleapis.com/old'));await request;assert.equal(p.opened.length,0);
  }
  for(const anchor of ['function openNewHireReview(id)','function closeModal(id)','function renderSensitiveVaultFiles(files = [])']){
    const at=source.indexOf(anchor);assert.ok(at>=0);assert.ok(source.slice(at,at+180).includes('invalidateSensitiveVaultDownload()'),anchor);
  }
});
test('authorization rejection denial malformed response and stale approval cannot open files or expose provider errors',async()=>{
  for(const value of ['reject',{data:{status:'denied',url:'https://storage.googleapis.com/denied'}},undefined,{data:{status:'authorized',url:42}}]){
    const p=fixture(),request=p.request('private/a.pdf');value==='reject'?p.pending[0].reject(Error('PRIVATE provider token')):p.pending[0].resolve(value);await request;
    assert.equal(p.opened.length,0);assert.equal(p.messages.length,1);assert.doesNotMatch(p.messages.join(''),/PRIVATE/);assert.equal(p.logs.length,0);assert.equal(p.pending.length,1);
  }
  const p=fixture(),request=p.request('private/a.pdf');p.account('reviewer-2');p.pending[0].resolve({data:{status:'approval-required',approvalId:'PRIVATE-old'}});await request;assert.equal(p.queues(),0);assert.equal(p.messages.length,0);
});
test('current second-approval result stays locked and synchronous reply reentry is rechecked immediately before opening',async()=>{
  const p=fixture(),request=p.request('private/a.pdf');p.pending[0].resolve({data:{status:'approval-required',approvalId:'synthetic-approval'}});await request;assert.equal(p.opened.length,0);assert.equal(p.queues(),1);
  const changed=fixture(),late=changed.request('private/a.pdf');changed.pending[0].resolve({data:{status:'authorized',get url(){changed.account('reviewer-2');return 'https://storage.googleapis.com/old';}}});await late;assert.equal(changed.opened.length,0);
});
test('a failed newer file authorization never revives an earlier successful authorization',async()=>{
  const p=fixture(),old=p.request('private/a.pdf'),newer=p.request('private/b.pdf');p.pending[1].reject(Error('PRIVATE denied'));await newer;
  const messages=p.messages.length;p.pending[0].resolve(authorized('https://storage.googleapis.com/old-a'));await old;
  assert.equal(p.opened.length,0);assert.equal(p.messages.length,messages);assert.equal(p.pending.length,2);assert.equal(p.logs.length,0);
});
