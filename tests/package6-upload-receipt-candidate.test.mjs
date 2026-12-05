import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import vm from 'node:vm';
import fs from 'node:fs';
import {buildUploadReceiptCandidate} from '../tools/package6-upload-receipt-candidate.mjs';
const require=createRequire(import.meta.url),policy=require('../functions-public-intake/public-upload-receipt-candidate');
const identity={path:'quarantine/newHireIntakes/synthetic-intake/payrollIdUploads/synthetic-grant.pdf',generation:'1234',size:9,contentType:'application/pdf',sha256:'a'.repeat(64)};
const request={intakeId:'synthetic-intake',authorizationId:'synthetic-grant',expirationDate:'',notes:'Synthetic private notes'};
const record={path:identity.path,objectIdentity:identity,securityStatus:'quarantined',malwareScanStatus:'pending',downloadable:false};
function fixture(){const receipt=policy.createUploadCompletionReceipt({request,record,totalCount:1});return {request:structuredClone(request),grant:{state:'scan-queued',folder:'payrollIdUploads',path:identity.path,objectIdentity:{...identity},usedAt:{synthetic:true},finalizationReceipt:receipt},records:[structuredClone(record)]};}
test('server-owned completion receipt confirms only original quarantined commit without raw notes or permission to release',()=>{
  const p=fixture(),result=policy.replayUploadCompletionReceipt(p);assert.equal(result.replayed,true);assert.equal(result.record.downloadable,false);assert.equal(result.scanQueueStatus,'check-current-status');
  assert.doesNotMatch(JSON.stringify(p.grant.finalizationReceipt),/Synthetic private notes/);
  assert.notEqual(result.record,p.grant.finalizationReceipt.record);
});
test('payload identity receipt and record changes or missing legacy witness stay held rather than create receipts',()=>{
  for(const mutate of [p=>p.request.notes+=' changed',p=>p.request.expirationDate='2027-01-01',p=>p.request.authorizationId+='other',p=>delete p.grant.finalizationReceipt,p=>p.grant.objectIdentity.generation='1235',p=>p.records[0].objectIdentity.sha256='b'.repeat(64),p=>p.records.push(p.records[0]),p=>p.grant.finalizationReceipt.record.downloadable=true,p=>p.grant.state='unknown',p=>p.records=[]]){
    const p=fixture();mutate(p);assert.throws(()=>policy.replayUploadCompletionReceipt(p),/remains unconfirmed/);
  }
});
test('no initial receipt can claim missing unsafe mismatched or malformed committed data',()=>{
  for(const mutation of [{downloadable:true},{securityStatus:'clean'},{malwareScanStatus:'clean'},{path:'different/path'}])assert.throws(()=>policy.createUploadCompletionReceipt({request,record:{...record,...mutation},totalCount:1}));
  assert.throws(()=>policy.createUploadCompletionReceipt({request:{...request,intakeId:'different-intake'},record,totalCount:1}));
  for(const totalCount of [0,13,1.5])assert.throws(()=>policy.createUploadCompletionReceipt({request,record,totalCount}));
});
test('extracted candidate used-grant readback returns zero writes signing queues or replacement grants and refuses changed secret/expiry',async()=>{
  const candidate=buildUploadReceiptCandidate(),start=candidate.source.indexOf('exports.finalizePublicIntakeUploadV2 ='),end=candidate.source.indexOf('exports.getSensitiveIntakeVaultV1 =',start);
  const p=fixture();let handler,storage=0,writes=0,reads=0;
  Object.assign(p.grant,{intakeId:request.intakeId,folder:'payrollIdUploads',grantTokenHash:'synthetic-hash',expiresAt:{toMillis:()=>Date.now()+60000}});
  const intake={active:true},ref={get:async()=>{reads++;return {exists:true,data:()=>intake};}};
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const scope={exports:{},VAULT_SERVICE_ACCOUNT:'synthetic',REGION:'us-central1',onCall:(_options,fn)=>(handler=fn),HttpsError,text:(v,max)=>String(v??'').trim().slice(0,max),requireActive:()=>{},
    safeEqualHex:(a,b)=>a===b,hashToken:t=>t==='synthetic-grant-secret'?'synthetic-hash':'other',
    replayUploadCompletionReceipt:policy.replayUploadCompletionReceipt,createUploadCompletionReceipt:policy.createUploadCompletionReceipt,
    vaultRef:()=>({get:async()=>({exists:true,data:()=>({payrollIdFiles:p.records})})}),
    admin:{storage:()=>{storage++;throw Error('unexpected Storage');}},
    db:{collection:name=>({doc:()=>name==='newHireIntakes'?ref:{get:async()=>({exists:true,data:()=>p.grant}),update:()=>writes++}}),runTransaction:()=>{writes++;throw Error('unexpected write');}}};
  vm.runInNewContext(candidate.source.slice(start,end),scope);
  const body={...request,token:'synthetic-intake-secret',grantToken:'synthetic-grant-secret'};
  const result=await handler({data:body});assert.equal(result.replayed,true);assert.equal(storage,0);assert.equal(writes,0);assert.equal(reads,2);
  await assert.rejects(handler({data:{...body,grantToken:'wrong'}}));p.grant.expiresAt={toMillis:()=>0};await assert.rejects(handler({data:body}));assert.equal(writes,0);
});
test('candidate composes existing inactive vault guards and stores receipt inside original atomic finalizer; parse only',()=>{
  const c=buildUploadReceiptCandidate();assert.equal(c.state,'INACTIVE_COMBINED_VAULT_UPLOAD_SOURCE_NOT_RUNTIME_QUALIFIED');
  const begin=c.source.indexOf('  await db.runTransaction(async transaction => {',c.source.indexOf('exports.finalizePublicIntakeUploadV2 ='));
  const end=c.source.indexOf("  let scanQueueStatus = 'queued';",begin),transaction=c.source.slice(begin,end);
  assert.match(transaction,/finalizationReceipt=createUploadCompletionReceipt/);assert.match(transaction,/objectIdentity, finalizationReceipt/);
  assert.match(c.source,/An independent Admin must approve/);new vm.Script('(function(require,module,exports){'+c.source+'\n})');
});

test('saved upload client and candidate finalizer compose commit lost application ack and read-only retry without another upload or private record',async()=>{
  const candidate=buildUploadReceiptCandidate(),a=candidate.source.indexOf('exports.finalizePublicIntakeUploadV2 ='),b=candidate.source.indexOf('exports.getSensitiveIntakeVaultV1 =',a);
  const rows={intake:{},vault:{payrollIdFiles:[]},grant:{intakeId:request.intakeId,state:'issued',folder:'payrollIdUploads',path:identity.path,name:'synthetic.pdf',label:'Social Security Card',size:9,contentType:'application/pdf',expiresAt:{toMillis:()=>Date.now()+60000},grantTokenHash:'synthetic-hash'}};
  let handler,writes=0,puts=0,queued=0;
  const ref=name=>({name,get:async()=>({exists:true,data:()=>rows[name]}),update:async value=>{writes++;Object.assign(rows[name],value);}});
  const file={getMetadata:async()=>[{size:9,contentType:'application/pdf',generation:'1234',metadata:{palUploadAuthorization:request.authorizationId,palSecurityStatus:'quarantine'}}],download:async()=>[Buffer.from('%PDF-test')],setMetadata:async()=>{puts++;}};
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const originalPolicy=require('../functions-public-intake/sensitive-vault-policy');
  const scope={exports:{},VAULT_SERVICE_ACCOUNT:'synthetic',REGION:'us-central1',onCall:(_options,fn)=>(handler=fn),HttpsError,text:(v,max)=>String(v??'').trim().slice(0,max),requireActive:()=>{},
    safeEqualHex:(left,right)=>left===right,hashToken:()=> 'synthetic-hash',vaultRef:()=>ref('vault'),safeFileName:v=>v,
    replayUploadCompletionReceipt:policy.replayUploadCompletionReceipt,createUploadCompletionReceipt:policy.createUploadCompletionReceipt,
    normalizeObjectIdentity:originalPolicy.normalizeObjectIdentity,fileSignatureMatches:()=>true,sha256StorageFile:async()=>identity.sha256,FieldValue:{serverTimestamp:()=>({synthetic:true})},
    admin:{storage:()=>({bucket:()=>({file:()=>file})})},queueInitialScan:async()=>{queued++;rows.grant.state='scan-queued';},
    db:{collection:name=>({doc:()=>ref(name==='newHireIntakes'?'intake':'grant')}),runTransaction:async callback=>{
      const staged=[];await callback({get:async r=>r.get(),set:(r,value)=>staged.push([r.name,value]),update:(r,value)=>staged.push([r.name,value])});
      for(const [name,value]of staged){writes++;Object.assign(rows[name],value);}
    }}};
  vm.runInNewContext(candidate.source.slice(a,b),scope);
  const data={...request,token:'synthetic-token',grantToken:'synthetic-grant-secret'};
  const source=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
  const start=source.indexOf('  function isTransientIntakeConfirmationError('),end=source.indexOf('  async function saveNewHireCertUploads()',start);
  let grants=0,uploads=0,attempts=0,committedWrites;
  const ui=vm.createContext({publicNewHireIntakeId:request.intakeId,publicNewHireAccessToken:data.token,employeeCenterAuthGeneration:0,
    document:{getElementById:()=>({files:[{name:'synthetic.pdf',size:9}]})},validateNewHireUploadFile:()=>'',newHireUploadMetadata:()=>({contentType:'application/pdf'}),
    createPublicIntakeUploadV2Callable:async()=>{grants++;return {data:{authorizationId:request.authorizationId,grantToken:data.grantToken,path:identity.path,uploadUrl:'https://storage.googleapis.com/synthetic',contentType:'application/pdf'}};},
    uploadNewHireFileResumable:async()=>{uploads++;},setTimeout:callback=>callback(),
    finalizePublicIntakeUploadV2Callable:async body=>{
      const result=await handler({data:body});attempts++;
      if(attempts===1){committedWrites=writes;throw Object.assign(Error('synthetic lost application acknowledgement'),{code:'functions/unavailable'});}
      return {data:result};
    }});
  vm.runInContext(source.slice(start,end),ui);
  // Actual saved client reuses the same grant through its existing bounded
  // retry; synthetic transport loses only the first post-commit application ack.
  const confirmed=await ui.uploadNewHireFormFile('synthetic','Social Security Card','payrollIdUploads','',request.notes);
  assert.equal(confirmed.replayed,true);assert.equal(grants,1);assert.equal(uploads,1);assert.equal(attempts,2);assert.equal(writes,committedWrites);
  assert.equal(rows.vault.payrollIdFiles.length,1);assert.ok(rows.grant.finalizationReceipt);assert.equal(rows.intake.payrollIdNotes,undefined);
  const before={writes,puts,queued};const replay=await handler({data});
  assert.equal(replay.replayed,true);assert.deepEqual({writes,puts,queued},before);assert.equal(rows.vault.payrollIdFiles.length,1);assert.equal(replay.record.downloadable,false);
  await assert.rejects(handler({data:{...data,notes:'changed payload'}}));assert.deepEqual({writes,puts,queued},before);
});

test('actual candidate transaction guard rejects expired missing or changed grants after Storage work',()=>{
  const source=buildUploadReceiptCandidate().source,start=source.indexOf('    if (!snap.exists || !authSnap.exists'),end=source.indexOf('\n',start);
  assert.ok(start>0&&end>start);const guard=source.slice(start,end);
  const grant={intakeId:'synthetic',folder:'payrollIdUploads',path:identity.path,name:'synthetic.pdf',label:'Social Security Card',size:9,contentType:'application/pdf',grantTokenHash:'synthetic-hash'};
  const make=()=>({snap:{exists:true},authSnap:{exists:true},currentGrant:{...grant,state:'issued',expiresAt:{toMillis:()=>Date.now()+60000}},grant,
    grantToken:'synthetic-secret',text:v=>v,hashToken:()=> 'synthetic-hash',safeEqualHex:(a,b)=>a===b,HttpsError:class extends Error{}});
  assert.doesNotThrow(()=>vm.runInNewContext(guard,make()));
  for(const mutate of [s=>s.snap.exists=false,s=>s.authSnap.exists=false,s=>s.currentGrant.expiresAt={toMillis:()=>0},s=>s.currentGrant.folder='certUploads',s=>s.currentGrant.path+='different',s=>s.currentGrant.label='different',s=>s.currentGrant.size=10,s=>s.currentGrant.state='scan-clean',s=>s.currentGrant.grantTokenHash='wrong']){
    const scope=make();mutate(scope);assert.throws(()=>vm.runInNewContext(guard,scope));
  }
});

test('verification mismatch branch preserves the object and makes no removed-file success claim',async()=>{
  const source=buildUploadReceiptCandidate().source,start=source.indexOf('    // Unverified object remains held'),end=source.indexOf('\n  }',start);
  assert.ok(start>0&&end>start);let deletes=0;const updates=[];
  const scope={file:{delete:()=>{deletes++;}},authorizationRef:{update:async row=>updates.push(row)},FieldValue:{serverTimestamp:()=>({synthetic:true})},HttpsError:class extends Error{constructor(code,message){super(message);this.code=code;}}};
  const result=vm.runInNewContext('(async()=>{'+source.slice(start,end)+'})()',scope);
  await assert.rejects(result,e=>e.code==='failed-precondition'&&/remains locked for review/.test(e.message)&&!/was removed/.test(e.message));
  assert.equal(deletes,0);assert.equal(updates.length,1);assert.equal(updates[0].state,'rejected');
});
