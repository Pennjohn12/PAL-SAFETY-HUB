// Actual saved payroll form and batch recovery module. Synthetic DOM/upload/refresh
// ports only: this proves local ownership behavior, not native/cloud acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page = fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const start = '  async function saveNewHirePayrollIdUploads() {';
const end = '  // PACKET_FINAL_REVIEW_PHASE7_2026_05_15';
assert.equal(page.split(start).length,2);
const form = page.slice(page.indexOf(start),page.indexOf(end,page.indexOf(start)));
const batch = fs.readFileSync(new URL('../assets/js/security/sensitive-upload-batch-recovery.js',import.meta.url),'utf8').replace('export function ','function ');
const deferred = () => {let resolve; const promise = new Promise(r=>{resolve=r;}); return {promise,resolve};};
function fixture(phase='refresh',{failUpload=false,failRefresh=false}={}) {
  const original=Object.freeze({name:'original.pdf'}), replacement=Object.freeze({name:'replacement.pdf'});
  const input=files=>{const node={files};Object.defineProperty(node,'value',{set(value){if(value==='')node.files=[];}});return node;};
  const selected=input([original]), later=input([]), button={}, notes={value:'Synthetic notes'}, status={textContent:''};
  const nodes=new Map([['newhire-payroll-driver-id',selected],['newhire-payroll-ss-card',later],['save-newhire-payroll-id-btn',button],
    ['newhire-payroll-notes',notes],['public-payroll-id-status',status]]);
  const entered=deferred(), release=deferred(), uploads=[],requests=[],messages=[],closed=[];let current=true;
  const c=vm.createContext({document:{getElementById:id=>nodes.get(id)},publicIntakeUploadInProgress:false,
    requireCloudConnection:()=>true,ensurePublicIntakeForUpload:()=>true,publicPayrollDocumentsBypassed:()=>false,
    capturePublicIntakeUploadContext:()=>({current:()=>current}),validateNewHireUploadFile:()=>'',currentPublicNewHireIntake:{payrollIdUploadCount:1},
    uploadPort:async (id,label,folder,expiry,notes,progress)=>{const file=nodes.get(id)?.files?.[0];uploads.push(file);requests.push({notes});if(phase==='upload'){entered.resolve();await release.promise;}
      progress?.(100,{});if(failUpload)throw Error('Synthetic unconfirmed upload');
      return {status:'quarantined',totalCount:uploads.length,record:{path:'quarantine/synthetic/'+id,securityStatus:'quarantined',malwareScanStatus:'pending',downloadable:false}};},
    refreshCurrentPublicIntakeQuiet:async()=>{if(phase==='refresh'){entered.resolve();await release.promise;}if(failRefresh)throw Error('Synthetic refresh failure');},
    closeModal:id=>closed.push(id),toast:message=>messages.push(message),newHireUploadErrorMessage:error=>error.message});
  vm.runInContext(batch+`\nconst sensitiveUploadBatchRecovery=createSensitiveUploadBatchRecovery({
    captureContext:capturePublicIntakeUploadContext,readFile:id=>document.getElementById(id)?.files?.[0],
    clearFile:(id,file)=>{const node=document.getElementById(id);if(node?.files?.[0]===file)node.value='';},upload:uploadPort});\n`+form,c);
  return {c,original,replacement,selected,later,button,notes,status,entered,release,uploads,requests,messages,closed,revoke:()=>{current=false;}};
}
const settled=f=>{assert.equal(f.c.publicIntakeUploadInProgress,false);assert.equal(f.button.disabled,false);assert.equal(f.button.textContent,'Save Payroll / ID Uploads');};

test('payroll original selection completes and retires normally',async()=>{
  const f=fixture(),pending=f.c.saveNewHirePayrollIdUploads();await f.entered.promise;f.release.resolve();await pending;
  assert.deepEqual(f.uploads,[f.original]);assert.equal(f.selected.files.length,0);assert.equal(f.notes.value,'');
  assert.deepEqual(f.closed,['modal-newhire-payroll-id-form']);settled(f);
});

test('payroll notes edited during refresh are not discarded or hidden',async()=>{
  const f=fixture(),pending=f.c.saveNewHirePayrollIdUploads();await f.entered.promise;
  f.notes.value='New unsaved notes';f.release.resolve();await pending;settled(f);
  assert.equal(f.notes.value,'New unsaved notes');assert.equal(f.closed.length,0);
});

for(const mode of ['replacement','new-selection'])test('payroll '+mode+' stays visible after original upload completes',async()=>{
  const f=fixture('upload'),pending=f.c.saveNewHirePayrollIdUploads();await f.entered.promise;
  const target=mode==='replacement'?f.selected:f.later;target.files=[f.replacement];f.release.resolve();await pending;settled(f);
  assert.deepEqual(f.uploads,[f.original]);assert.equal(target.files[0],f.replacement,'actual batch must preserve unuploaded selection');
  assert.equal(f.closed.length,0,'form must not hide remaining selected work behind a success close');
});

for(const phase of ['upload','refresh'])test('payroll stale '+phase+' completion resets button without publishing old-context guidance',async()=>{
  const f=fixture(phase),pending=f.c.saveNewHirePayrollIdUploads();await f.entered.promise;
  f.revoke();f.release.resolve();await pending;settled(f);
  assert.equal(f.closed.length,0);assert.equal(f.status.textContent,'');assert.deepEqual(f.messages,[]);
});

test('overlapping payroll save never repeats the upload or releases the first busy owner',async()=>{
 const f=fixture('upload'),first=f.c.saveNewHirePayrollIdUploads();await f.entered.promise;
 await f.c.saveNewHirePayrollIdUploads();assert.equal(f.button.disabled,true);assert.equal(f.c.publicIntakeUploadInProgress,true);
 f.release.resolve();await first;assert.deepEqual(f.uploads,[f.original]);settled(f);
});

test('payroll pending upload uses original trimmed notes and preserves edited raw notes',async()=>{
 const f=fixture('upload');f.notes.value='  Original notes  ';const pending=f.c.saveNewHirePayrollIdUploads();await f.entered.promise;
 f.notes.value='  New notes  ';f.release.resolve();await pending;
 assert.equal(f.requests[0].notes,'Original notes');assert.equal(f.notes.value,'  New notes  ');assert.equal(f.closed.length,0);settled(f);
});

test('unconfirmed payroll upload keeps selection and notes and cannot be locally replayed',async()=>{
 const f=fixture('upload',{failUpload:true}),pending=f.c.saveNewHirePayrollIdUploads();await f.entered.promise;f.release.resolve();await pending;
 assert.equal(f.selected.files[0],f.original);assert.equal(f.notes.value,'Synthetic notes');assert.equal(f.closed.length,0);settled(f);
 await f.c.saveNewHirePayrollIdUploads();assert.equal(f.uploads.length,1);assert.equal(f.selected.files[0],f.original);settled(f);
});

test('current-context summary failure preserves confirmed retirement and gives no-reupload guidance',async()=>{
 const f=fixture('refresh',{failRefresh:true}),pending=f.c.saveNewHirePayrollIdUploads();await f.entered.promise;f.release.resolve();await pending;
 assert.equal(f.selected.files.length,0);assert.equal(f.uploads.length,1);assert.equal(f.notes.value,'Synthetic notes');assert.equal(f.closed.length,0);
 assert.match(f.messages.at(-1),/Do not upload them again/);settled(f);
});
