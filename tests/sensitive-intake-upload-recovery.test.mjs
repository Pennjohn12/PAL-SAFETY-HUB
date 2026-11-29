import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const start=source.indexOf('  function isTransientIntakeConfirmationError('),end=source.indexOf('  async function saveNewHireCertUploads()',start);
assert.ok(start>0&&end>start);
const grant={authorizationId:'synthetic-grant-1234',grantToken:'synthetic-secret',uploadUrl:'https://storage.googleapis.com/synthetic-upload',path:'quarantine/newHireIntakes/synthetic-intake/payrollIdUploads/synthetic-grant-1234.pdf',contentType:'application/pdf'};
const receipt=()=>({data:{status:'quarantined',totalCount:1,scanQueueStatus:'queued',record:{path:grant.path,securityStatus:'quarantined',malwareScanStatus:'pending',downloadable:false}}});
function fixture(){
  const calls=[],file={name:'synthetic.pdf',size:9};let puts=0,delays=0;
  const c=vm.createContext({publicNewHireIntakeId:'synthetic-intake',publicNewHireAccessToken:'synthetic-token',employeeCenterAuthGeneration:0,
    document:{getElementById:()=>({files:[file]})},validateNewHireUploadFile:()=>'',newHireUploadMetadata:()=>({contentType:'application/pdf'}),
    createPublicIntakeUploadV2Callable:async data=>{calls.push({route:'grant',data});return {data:{...grant}};},
    uploadNewHireFileResumable:async()=>{puts++;},
    finalizePublicIntakeUploadV2Callable:async data=>{calls.push({route:'finalize',data});return receipt();},
    setTimeout:cb=>{delays++;cb();}});
  vm.runInContext(source.slice(start,end),c);
  return {c,calls,puts:()=>puts,delays:()=>delays,upload:()=>c.uploadNewHireFormFile('synthetic-file','Social Security Card','payrollIdUploads'),
    change:()=>{c.publicNewHireIntakeId='synthetic-other';c.publicNewHireAccessToken='synthetic-other-token';++c.employeeCenterAuthGeneration;}};
}

test('actual upload returns only a matching quarantined receipt and never claims clean or downloadable',async()=>{
  const p=fixture(),data=await p.upload();assert.equal(data.status,'quarantined');assert.equal(data.record.downloadable,false);assert.equal(p.puts(),1);
  assert.deepEqual(p.calls.map(c=>c.route),['grant','finalize']);
  assert.equal(p.calls[0].data.intakeId,p.calls[1].data.intakeId);assert.equal(p.calls[0].data.token,p.calls[1].data.token);
  assert.equal(p.calls[1].data.authorizationId,grant.authorizationId);assert.equal(p.calls[1].data.grantToken,grant.grantToken);
});

test('changed intake during grant or PUT prevents later upload/finalization and retains unconfirmed state',async()=>{
  for(const stage of ['grant','put']){
    const p=fixture();if(stage==='grant')p.c.createPublicIntakeUploadV2Callable=async()=>{p.change();return {data:grant};};
    else p.c.uploadNewHireFileResumable=async()=>p.change();
    await assert.rejects(p.upload(),error=>error.palUploadStage==='upload'&&/unconfirmed/.test(error.message));
    assert.equal(p.calls.filter(c=>c.route==='finalize').length,0);if(stage==='grant')assert.equal(p.puts(),0);
  }
});

test('missing wrong-path unsafe and malformed final receipts fail without fake local success or a second grant',async()=>{
  for(const mutation of [()=>undefined,()=>({data:{}}),()=>({data:{status:'quarantined'}}),r=>{r.data.record.path+='other';return r;},r=>{r.data.record.downloadable=true;return r;},r=>{r.data.record.malwareScanStatus='clean';return r;},r=>{r.data.totalCount=0;return r;}]){
    const p=fixture();p.c.finalizePublicIntakeUploadV2Callable=async()=>mutation(receipt());
    await assert.rejects(p.upload(),error=>error.palUploadStage==='packet'&&/not confirmed/.test(error.message));
    assert.equal(p.calls.filter(c=>c.route==='grant').length,1);assert.equal(p.puts(),1);
  }
});

test('bounded transient confirmation retries reuse the exact grant request and never upload another object',async()=>{
  const p=fixture(),requests=[];let count=0;
  p.c.finalizePublicIntakeUploadV2Callable=async data=>{requests.push(data);if(++count<3)throw Object.assign(Error('synthetic interruption'),{code:'functions/unavailable'});return receipt();};
  await p.upload();assert.equal(count,3);assert.equal(p.delays(),2);assert.equal(p.puts(),1);assert.equal(p.calls.filter(c=>c.route==='grant').length,1);
  assert.ok(requests.every(r=>r===requests[0]&&Object.isFrozen(r)));assert.equal(requests[0].token,'synthetic-token');
});

test('session expiry and commit-then-lost-ack followed by used-grant denial remain unconfirmed without reupload',async()=>{
  for(const committed of [false,true]){
    const p=fixture();let finalizations=0,writes=0;
    p.c.finalizePublicIntakeUploadV2Callable=async()=>{finalizations++;
      if(committed&&finalizations===1){writes++;throw Object.assign(Error('synthetic lost acknowledgement'),{code:'functions/unavailable'});}
      throw Object.assign(Error('synthetic expired or already-used grant'),{code:'functions/permission-denied'});
    };
    await assert.rejects(p.upload(),error=>error.palUploadStage==='packet');assert.equal(p.puts(),1);
    assert.equal(p.calls.filter(c=>c.route==='grant').length,1);assert.equal(writes,committed?1:0);assert.equal(finalizations,committed?2:1);
  }
});

test('Auth ABA or intake change after confirmation settlement or during retry delay rejects stale completion',async()=>{
  const p=fixture();p.c.finalizePublicIntakeUploadV2Callable=async()=>{p.c.employeeCenterAuthGeneration+=2;return receipt();};
  await assert.rejects(p.upload(),error=>error.palUploadStage==='packet');
  const retry=fixture();let requests=0;retry.c.finalizePublicIntakeUploadV2Callable=async()=>{requests++;throw Object.assign(Error('synthetic interruption'),{code:'functions/unavailable'});};
  retry.c.setTimeout=cb=>{retry.change();cb();};await assert.rejects(retry.upload(),error=>error.palUploadStage==='packet');assert.equal(requests,1);
});

test('outer certification and payroll save loops recheck context before next file and before clearing selected work',()=>{
  for(const [anchor,next]of [['async function saveNewHireCertUploads()','async function saveNewHirePayrollIdUploads()'],['async function saveNewHirePayrollIdUploads()','function getNewHirePacketChecklist(']]){
    const a=source.indexOf(anchor),b=source.indexOf(next,a+anchor.length),text=source.slice(a,b);
    assert.ok(a>0&&b>a);assert.match(text,/(?:const )?context = capturePublicIntakeUploadContext\(\)/);
    if(anchor.includes('Payroll')){
      assert.match(text,/await sensitiveUploadBatchRecovery.run\(inputs, notes/);
      assert.doesNotMatch(text,/inputs.forEach/);
      assert.ok(text.indexOf('if (!context.current())',text.indexOf('await refreshCurrentPublicIntakeQuiet()'))<text.indexOf("notesInput.value = ''"));
      const recovery=fs.readFileSync(new URL('../assets/js/security/sensitive-upload-batch-recovery.js',import.meta.url),'utf8');
      assert.match(recovery,/for \(const item of selected\)/);
      assert.match(recovery,/epoch !== generation \|\| !current\(context\)/);
      assert.match(recovery,/readFile\(item.inputId\) !== item.file/);
      assert.match(recovery,/readFile\(inputId\) === record.file/);
    }else{
      assert.ok((text.match(/if \(!context.current\(\)\)/g)||[]).length>=3);
      assert.match(text,/for \(const \{inputId, label, file, expirationDate\} of selectedCerts\)/);
      assert.match(text,/input\?\.files\?\.\[0\] === file/);
      assert.doesNotMatch(text,/certInputs.forEach/);
      const retired=text.indexOf("input.value = ''"), settled=text.indexOf('if (!context.current())',text.indexOf('await uploadNewHireFormFile'));
      assert.ok(settled>0&&settled<retired);
      assert.ok(text.indexOf('if (!context.current())',text.indexOf('await refreshCurrentPublicIntakeQuiet()'))<text.indexOf("notesInput.value = ''"));
    }
  }
});

test('ambiguous finalization guidance does not promise duplicate prevention or tell the employee to upload again',()=>{
  const p=fixture(),a=source.indexOf('  function newHireUploadErrorMessage('),b=source.indexOf('  function newHireUploadMetadata(',a);
  vm.runInContext(source.slice(a,b),p.c);
  for(const code of ['functions/unavailable','functions/deadline-exceeded','functions/internal','functions/permission-denied','']){
    const message=p.c.newHireUploadErrorMessage({code,message:'PRIVATE provider token'},'Payroll / ID upload','packet');
    assert.doesNotMatch(message,/Tap Save|tap Save|will not create a duplicate|PRIVATE/);assert.match(message,/PAL|Office/);
  }
  assert.doesNotMatch(source.slice(source.indexOf('  async function saveNewHireCertUploads()'),source.indexOf('  function getNewHirePacketChecklist(')),/console\.error/);
});

test('public completion uses the ordinary server count rather than needing or trusting a sensitive legacy file array',()=>{
  const p=fixture(),a=source.indexOf('  function getNewHirePacketChecklist('),b=source.indexOf('  function updatePublicPacketChecklist(',a);
  vm.runInContext(source.slice(a,b),p.c);
  assert.equal(p.c.getNewHirePacketChecklist({payrollIdUploadCount:1}).payroll,true);
  assert.equal(p.c.getNewHirePacketChecklist({payrollIdFiles:[{name:'PRIVATE legacy identity'}]}).payroll,false);
  assert.equal(p.c.getNewHirePacketChecklist({payrollIdUploadCount:'1'}).payroll,false);
  assert.equal(p.c.getNewHirePacketChecklist({existingEmployeePayrollDocsOnFile:true}).payroll,true);
  const section=source.slice(source.indexOf('  async function saveNewHirePayrollIdUploads()'),source.indexOf('  async function finalSubmitPublicNewHirePacket()'));
  assert.doesNotMatch(section,/payrollIdFiles/);assert.match(section,/payrollIdUploadCount/);
});
