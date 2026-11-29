import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const begin=source.indexOf('  async function loadSensitiveVaultForReview()');
const end=source.indexOf('  async function verifyExistingEmployeePayrollDocs(',begin);
assert.ok(begin>0&&end>begin);
function fixture(){
  const calls=[],opened=[],messages=[],logs=[],rendered=[];
  let intake='synthetic-intake-1',modal=true,office=true,admin=true,followups=false;
  const target={textContent:'',innerHTML:''},purpose={value:'Synthetic payroll processing'};
  const rpc=route=>data=>new Promise((resolve,reject)=>{
    calls.push({route,data:JSON.parse(JSON.stringify(data)),resolve,reject});
    if(followups&&calls.length>1)resolve(route==='queue'?{data:{approvals:[]}}:{data:{vault:{payrollIdFiles:[]}}});
  });
  const c=vm.createContext({currentUser:{uid:'synthetic-reviewer-A'},auth:{currentUser:{uid:'synthetic-reviewer-A'}},employeeCenterAuthGeneration:0,sensitiveApprovalRecoveryContextGeneration:0,
    sensitiveDocumentJourney:{clear(){}}, // This fixture isolates the original helpers; the app fixture mounts the controller.
    currentReviewIntake:()=>({id:intake}),requireSensitiveVaultPurpose:()=>purpose.value,isOfficeRole:()=>office,isAdminRole:()=>admin,
    document:{getElementById:id=>id==='sensitive-vault-files'?target:id==='sensitive-vault-purpose'?purpose:id==='modal-newhire-review'?{classList:{contains:()=>modal}}:null},
    window:{open:(...args)=>{opened.push(args);return {};}},toast:message=>messages.push(message),console:{error:(...args)=>logs.push(args)},
    esc:value=>String(value??'').replace(/[&<>'"]/g,'_'),
    renderSensitiveVaultFiles:files=>{c.invalidateSensitiveVaultDownload();rendered.push(files);target.textContent=JSON.stringify(files);},
    getSensitiveIntakeVaultV1Callable:rpc('status'),requestIntakeCertificationDownloadV1Callable:rpc('certification'),
    requestSensitiveIntakeDownloadV1Callable:rpc('download'),requestSensitiveFalsePositiveReviewV1Callable:rpc('rescan'),
    listSensitiveVaultApprovalsV1Callable:rpc('queue'),approveSensitiveIntakeDownloadV1Callable:rpc('approve-download'),approveSensitiveFalsePositiveReviewV1Callable:rpc('approve-rescan')});
  vm.runInContext('let sensitiveVaultDownloadGeneration=0,selectedSensitiveVaultDownload=null;\n'+source.slice(begin,end),c);
  return {c,calls,opened,messages,logs,rendered,target,purpose,resolveFollowups:()=>{followups=true;},
    account:uid=>{c.currentUser=uid?{uid}:null;c.auth.currentUser=uid?{uid}:null;++c.employeeCenterAuthGeneration;c.clearSensitiveVaultView();},
    intake:id=>{intake=id;c.invalidateSensitiveVaultDownload();},close:()=>{modal=false;c.clearSensitiveVaultView();},role:(o,a)=>{office=o;admin=a;}};
}
const workflows=[
  {name:'status',start:p=>p.c.loadSensitiveVaultForReview(),reply:{data:{vault:{payrollIdFiles:[{path:'quarantine/synthetic-a.pdf'}]}}}},
  {name:'certification',start:p=>p.c.requestCertificationDownload(encodeURIComponent('quarantine/synthetic-a.pdf')),reply:{data:{status:'authorized',url:'https://storage.googleapis.com/synthetic-only'}}},
  {name:'rescan',start:p=>p.c.requestSensitiveFalsePositiveReview(encodeURIComponent('quarantine/synthetic-a.pdf')),reply:{data:{status:'pending-rescan',reviewId:'synthetic-rescan'}}},
  {name:'queue',start:p=>p.c.loadSensitiveApprovalQueue(),reply:{data:{approvals:[{id:'synthetic-approval',kind:'download',intakeId:'synthetic-intake-1',purpose:'Synthetic processing',path:'quarantine/synthetic-a.pdf'}]}}},
  {name:'approve-download',start:p=>p.c.approveSensitiveQueueItem('download','synthetic-approval'),reply:{data:{status:'approved'}}},
  {name:'approve-rescan',start:p=>p.c.approveSensitiveQueueItem('false-positive','synthetic-approval'),reply:{data:{status:'approved'}}}
];

test('saved document status/certification/approval handlers dispatch only explicit fixed routes with exact selectors',async()=>{
  for(const w of workflows){
    const p=fixture(),pending=w.start(p);assert.equal(p.calls.length,1,w.name);assert.equal(p.calls[0].route,w.name);
    p.resolveFollowups();p.calls[0].resolve(w.reply);
    // Successful mutations explicitly refresh status/queue once, never repeat the write.
    await pending;assert.equal(p.logs.length,0);assert.ok(p.calls.length<=2);
    if(w.name==='certification')assert.equal(p.opened.length,1);
    if(w.name==='status')assert.equal(p.rendered.length,1);
    if(w.name==='queue')assert.match(p.target.innerHTML,/synthetic-approval/);
    if(['status','certification','rescan'].includes(w.name))assert.equal(p.calls[0].data.intakeId,'synthetic-intake-1');
  }
});

test('every document operation discards late success and failure after Auth ABA signout intake switch or modal close',async()=>{
  for(const w of workflows)for(const transition of [p=>{p.account('synthetic-B');p.account('synthetic-reviewer-A');},p=>p.account(null),p=>p.intake('other-intake'),p=>p.close()])for(const fail of [false,true]){
    const p=fixture(),pending=w.start(p);transition(p);const before={text:p.target.textContent,html:p.target.innerHTML};
    fail?p.calls[0].reject(Error('PRIVATE provider token')):p.calls[0].resolve(w.reply);await pending;
    assert.equal(p.calls.length,1,w.name);assert.equal(p.opened.length,0);assert.equal(p.messages.length,0);assert.equal(p.rendered.length,0);assert.equal(p.logs.length,0);
    assert.deepEqual({text:p.target.textContent,html:p.target.innerHTML},before);
  }
});

test('new document request wins across status queue certification and download without stale failure clearing its content',async()=>{
  for(const fail of [false,true]){
    const p=fixture(),old=p.c.loadSensitiveVaultForReview(),newer=p.c.loadSensitiveApprovalQueue();
    p.calls[1].resolve(workflows.find(w=>w.name==='queue').reply);await newer;const html=p.target.innerHTML;
    fail?p.calls[0].reject(Error('PRIVATE OLD')):p.calls[0].resolve(workflows[0].reply);await old;
    assert.equal(p.target.innerHTML,html);assert.equal(p.rendered.length,0);assert.equal(p.messages.length,0);
    const cert=p.c.requestCertificationDownload('quarantine%2Fa.pdf'),download=p.c.requestSensitiveVaultDownload('quarantine%2Fb.pdf');
    p.calls[3].resolve({data:{status:'authorized',url:'https://storage.googleapis.com/synthetic-new'}});await download;
    p.calls[2].resolve(workflows[1].reply);await cert;assert.equal(p.opened.length,1);assert.match(p.opened[0][0],/synthetic-new/);
  }
});

test('revoked UI eligibility malformed replies and denied or interrupted writes stay locked with no automatic retry or raw errors',async()=>{
  for(const w of workflows){
    const p=fixture(),pending=w.start(p);p.role(false,false);p.calls[0].resolve(w.reply);await pending;
    assert.equal(p.opened.length,0);assert.equal(p.messages.length,0);assert.equal(p.calls.length,1);
    const denied=fixture(),request=w.start(denied);denied.calls[0].reject(Error('PRIVATE expired-session or lost acknowledgement'));await request;
    assert.equal(denied.calls.length,1);assert.equal(denied.logs.length,0);assert.equal(denied.messages.length,1);assert.doesNotMatch(denied.messages.join(''),/PRIVATE/);
    assert.equal(denied.opened.length,0);
  }
  for(const w of workflows.filter(w=>['status','certification','queue'].includes(w.name))){
    const p=fixture(),pending=w.start(p);p.calls[0].resolve({data:{}});await pending;assert.equal(p.opened.length,0);assert.equal(p.messages.length,1);
  }
});

test('queue rendering and certification response getters cannot commit after synchronous Auth reentry',async()=>{
  const p=fixture(),request=p.c.loadSensitiveApprovalQueue();const row={kind:'download',id:'synthetic-approval',purpose:'PRIVATE OLD',path:'a.pdf'};
  Object.defineProperty(row,'intakeId',{get(){p.account('synthetic-B');return 'PRIVATE OLD';}});
  p.calls[0].resolve({data:{approvals:[row]}});await request;assert.doesNotMatch(p.target.innerHTML,/PRIVATE OLD/);
  const cert=fixture(),pending=cert.c.requestCertificationDownload('quarantine%2Fa.pdf');const data={status:'authorized'};
  Object.defineProperty(data,'url',{get(){cert.account(null);return 'https://storage.googleapis.com/PRIVATE-old';}});
  cert.calls[0].resolve({data});await pending;assert.equal(cert.opened.length,0);
});

test('invalid approval selectors never dispatch and Auth/logout/close clear saved protected DOM and purpose',()=>{
  const p=fixture();for(const [kind,id]of [['unknown','valid'],['download',"bad'id"],['false-positive','bad/path'],['download',''],['download','synthetic-id\n']])p.c.approveSensitiveQueueItem(kind,id);
  assert.equal(p.calls.length,0);p.target.textContent='PRIVATE';p.purpose.value='PRIVATE purpose';p.account(null);
  assert.equal(p.purpose.value,'');assert.doesNotMatch(p.target.textContent,/PRIVATE/);
  for(const anchor of ['onAuthStateChanged(auth, async user => {','async function doLogout()','function closeModal(id)']){
    const at=source.indexOf(anchor);assert.ok(at>0);assert.match(source.slice(at,at+300),/clearSensitiveVaultView\(\)/);
  }
});

test('interrupted committed approval or rescan never implies rollback success or automatic resend; explicit readback is separate',async()=>{
  for(const w of workflows.filter(w=>['rescan','approve-download','approve-rescan'].includes(w.name))){
    const p=fixture(),pending=w.start(p);let writes=0;
    // Synthetic server port commits then loses its application acknowledgement.
    writes++;p.calls[0].reject(Error('PRIVATE lost ack after commit'));await pending;
    assert.equal(writes,1);assert.equal(p.calls.length,1);assert.equal(p.opened.length,0);
    assert.match(p.messages.join(''),/not confirmed/);assert.doesNotMatch(p.messages.join(''),/recorded|rollback|was denied|PRIVATE/);
    const refresh=p.c.loadSensitiveVaultForReview();assert.equal(p.calls.length,2);assert.equal(p.calls[1].route,'status');
    p.calls[1].resolve({data:{vault:{payrollIdFiles:[]}}});await refresh;
    assert.equal(writes,1);assert.equal(p.calls.length,2);assert.equal(p.opened.length,0);
    for(const data of [undefined,{}, {status:'denied'},{status:'authorized'}, {status:'pending-rescan',reviewId:''}, {status:'pending-rescan',reviewId:'synthetic-id\n'}]){
      const malformed=fixture(),request=w.start(malformed);malformed.calls[0].resolve({data});await request;
      assert.equal(malformed.calls.length,1);assert.match(malformed.messages.join(''),/not confirmed/);assert.equal(malformed.opened.length,0);
    }
  }
});
