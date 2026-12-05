// Actual saved certification form; synthetic upload/refresh/DOM only.
// Regression checks for selection ownership, not native upload acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
const start = '  async function saveNewHireCertUploads() {';
const end = '  async function saveNewHirePayrollIdUploads() {';
assert.equal(page.split(start).length, 2);
const source = page.slice(page.indexOf(start), page.indexOf(end, page.indexOf(start)));
const defer = () => {let resolve; const promise = new Promise(r => {resolve = r;}); return {promise, resolve};};
function fixture(phase, {secondSelected=false, failSecond=false}={}) {
  const original = Object.freeze({name:'original.pdf'}), replacement = Object.freeze({name:'replacement.pdf'});
  const input = files => {const node = {files}; Object.defineProperty(node, 'value', {set(value) {if (value === '') node.files = [];}}); return node;};
  const selected = input([original]), second = Object.freeze({name:'second.pdf'}), later = input(secondSelected ? [second] : []);
  const nodes = new Map([['newhire-cert-osha', selected], ['newhire-cert-sst', later], ['save-newhire-cert-upload-btn', {}],
    ['newhire-cert-notes', {value:'Synthetic notes'}], ['public-cert-upload-status', {}]]);
  const entered = defer(), release = defer(), uploads = [], requests = [], messages = [], closed = [];
  const c = vm.createContext({document:{getElementById:id=>nodes.get(id)}, publicIntakeUploadInProgress:false,
    requireCloudConnection:()=>true, ensurePublicIntakeForUpload:()=>true, capturePublicIntakeUploadContext:()=>({current:()=>true}),
    validateNewHireUploadFile:()=>'', currentPublicNewHireIntake:{certFiles:[{}]},
    uploadNewHireFormFile:async (id,label,folder,expirationDate,notes)=>{const file = nodes.get(id)?.files?.[0]; if (!file) return null;
      requests.push({id,label,folder,expirationDate,notes}); uploads.push(file); if (phase === 'upload' && id === 'newhire-cert-osha') {entered.resolve(); await release.promise;}
      if (failSecond && id === 'newhire-cert-sst') throw Object.assign(Error('Synthetic second upload uncertain'), {palUploadStage:'packet'});
      return {totalCount:uploads.length};},
    refreshCurrentPublicIntakeQuiet:async()=>{if (phase === 'refresh') {entered.resolve(); await release.promise;}},
    closeModal:id=>closed.push(id), toast:message=>messages.push(message), newHireUploadErrorMessage:error=>error.message});
  vm.runInContext(source,c);
  return {c,selected,original,replacement,second,later,nodes,entered,release,uploads,requests,messages,closed};
}
for (const phase of ['upload','refresh']) test('certification form retains a replacement File selected during '+phase, async()=>{
  const f = fixture(phase), pending = f.c.saveNewHireCertUploads(); await f.entered.promise;
  f.selected.files = [f.replacement]; f.release.resolve(); await pending;
  assert.deepEqual(f.uploads,[f.original]);
  assert.equal(f.selected.files[0],f.replacement,'completion may retire only the File whose upload was confirmed');
  assert.equal(f.closed.length,0);
});


test('overlapping certification Save does not dispatch the same original File twice', async()=>{
  const f = fixture('upload'), first = f.c.saveNewHireCertUploads(); await f.entered.promise;
  const second = f.c.saveNewHireCertUploads();
  f.release.resolve(); await Promise.all([first,second]);
  assert.deepEqual(f.uploads,[f.original]);
});

test('new selection in originally empty certification input is left for the next Save', async()=>{
  const f = fixture('upload'), pending = f.c.saveNewHireCertUploads(); await f.entered.promise;
  f.later.files = [f.replacement]; f.release.resolve(); await pending;
  assert.deepEqual(f.uploads,[f.original],'new selection was not part of the explicit Save batch');
  assert.equal(f.later.files[0],f.replacement);
});

test('changed later certification selection is not silently substituted into the original batch', async()=>{
  const f = fixture('upload',{secondSelected:true}), pending = f.c.saveNewHireCertUploads(); await f.entered.promise;
  f.later.files = [f.replacement]; f.release.resolve(); await pending;
  assert.deepEqual(f.uploads,[f.original],'neither absent original nor replacement may dispatch');
  assert.equal(f.later.files[0],f.replacement);
});

test('notes edited while certification refresh is pending remain available', async()=>{
  const f = fixture('refresh'), pending = f.c.saveNewHireCertUploads(); await f.entered.promise;
  f.nodes.get('newhire-cert-notes').value = 'New unsaved notes'; f.release.resolve(); await pending;
  assert.equal(f.nodes.get('newhire-cert-notes').value,'New unsaved notes');
});

test('confirmed original certification retires even if a subsequent selected upload is uncertain', async()=>{
  const f = fixture('upload',{secondSelected:true,failSecond:true}), pending = f.c.saveNewHireCertUploads(); await f.entered.promise;
  f.release.resolve(); await pending;
  assert.deepEqual(f.uploads,[f.original,f.second]);
  assert.equal(f.selected.files.length,0,'confirmed first File must not remain selected for accidental replay');
  assert.equal(f.later.files[0],f.second,'uncertain second File stays selected for reconciliation');
  assert.equal(f.closed.length,0);
});


test('unchanged successful form retires both confirmed originals and closes once',async()=>{
 const f=fixture('none',{secondSelected:true});await f.c.saveNewHireCertUploads();
 assert.deepEqual(f.uploads,[f.original,f.second]);assert.equal(f.selected.files.length,0);assert.equal(f.later.files.length,0);
 assert.deepEqual(f.closed,['modal-newhire-cert-upload-form']);assert.equal(f.nodes.get('newhire-cert-notes').value,'');
 assert.equal(f.c.publicIntakeUploadInProgress,false);assert.equal(f.nodes.get('save-newhire-cert-upload-btn').disabled,false);
});

test('batch preserves original expiry and notes while retaining later user edits',async()=>{
 const f=fixture('upload',{secondSelected:true});f.nodes.set('newhire-cert-sst-exp',{value:'2027-01-01'});
 const pending=f.c.saveNewHireCertUploads();await f.entered.promise;
 f.nodes.get('newhire-cert-sst-exp').value='2028-01-01';f.nodes.get('newhire-cert-notes').value='New notes';
 f.release.resolve();await pending;
 assert.equal(f.requests[1].expirationDate,'2027-01-01');assert.equal(f.requests[1].notes,'Synthetic notes');
 assert.equal(f.nodes.get('newhire-cert-sst-exp').value,'2028-01-01');assert.equal(f.nodes.get('newhire-cert-notes').value,'New notes');
 assert.equal(f.closed.length,0);
});

for(const phase of ['upload','refresh'])test('stale certification context during '+phase+' cannot retire or publish late completion',async()=>{
 const f=fixture(phase);let current=true;f.c.capturePublicIntakeUploadContext=()=>({current:()=>current});
 const pending=f.c.saveNewHireCertUploads();await f.entered.promise;current=false;f.release.resolve();await pending;
 assert.equal(f.closed.length,0);assert.equal(f.messages.length,0);assert.equal(f.nodes.get('public-cert-upload-status').textContent,undefined);
 assert.equal(f.nodes.get('newhire-cert-notes').value,'Synthetic notes');assert.equal(f.c.publicIntakeUploadInProgress,false);
 assert.equal(f.selected.files.length,phase==='upload'?1:0);
});

test('stale completion releases only generic busy controls so a later valid intake can save',async()=>{
 const f=fixture('upload');let current=true;f.c.capturePublicIntakeUploadContext=()=>({current:()=>current});
 const pending=f.c.saveNewHireCertUploads();await f.entered.promise;current=false;f.release.resolve();await pending;
 const button=f.nodes.get('save-newhire-cert-upload-btn');
 assert.equal(button.disabled,false);assert.equal(button.textContent,'Save Certification Uploads');
 assert.equal(f.c.publicIntakeUploadInProgress,false);assert.equal(f.messages.length,0);assert.equal(f.closed.length,0);
 assert.equal(f.nodes.get('public-cert-upload-status').textContent,undefined);assert.equal(f.selected.files[0],f.original);
 assert.equal(f.nodes.get('newhire-cert-notes').value,'Synthetic notes');
 // Represent a distinct valid intake/selection, not retrying the uncertain old File.
 current=true;f.selected.files=[f.replacement];await f.c.saveNewHireCertUploads();
 assert.deepEqual(f.uploads,[f.original,f.replacement]);assert.equal(f.selected.files.length,0);
 assert.equal(f.closed.length,1);assert.equal(button.disabled,false);assert.equal(f.c.publicIntakeUploadInProgress,false);
});
