// Actual final submit/read/save and upload-form admission. Synthetic RPC/DOM only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const base=new URL('./sensitive-intake-submit-context.test.mjs',import.meta.url);
let source=fs.readFileSync(base,'utf8');source=source.slice(0,source.indexOf("test('actual final submission"));
source=source.replaceAll('import.meta.url',JSON.stringify(base.href));
const {fixture:baseFixture}=await import('data:text/javascript;base64,'+Buffer.from(source+'\nexport {fixture};').toString('base64'));
const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
function section(start,end){const a=page.indexOf(start),b=page.indexOf(end,a+start.length);assert.ok(a>=0&&b>a);return page.slice(a,b);}
const forms=section('  async function saveNewHireCertUploads()', '  // PACKET_FINAL_REVIEW_PHASE7_2026_05_15');
const flush=()=>new Promise(resolve=>setImmediate(resolve));
const reply={data:{intake:{id:'intake-a',w4Completed:true}}};
function fixture(){const f=baseFixture();Object.assign(f.c,{publicIntakeUploadInProgress:false,currentUser:{uid:'same-user'},auth:{currentUser:{uid:'same-user'}}});return f;}
async function preflight(f){f.reads[0].resolve(reply);await flush();}
async function finish(f,pending,failure=false){if(f.writes[0])failure?f.writes[0].reject(Error('PRIVATE')):f.writes[0].resolve({data:{submitted:true}});await pending;}
function noSuccess(f){assert.equal(f.node('public-intake-status-card').innerHTML,'');assert.notEqual(f.node('public-intake-form-card').style.display,'none');assert.equal(f.messages.some(x=>x.includes('Packet submitted')),false);}

test('active upload prevents final submission admission and does not release its owner',async()=>{
 const f=fixture();f.c.publicIntakeUploadInProgress=true;const pending=f.c.finalSubmitPublicNewHirePacket();
 if(f.reads[0]){await preflight(f);await finish(f,pending);}else await pending;
 assert.equal(f.reads.length,0);assert.equal(f.writes.length,0);assert.equal(f.c.publicIntakeUploadInProgress,true);noSuccess(f);
});

test('final submit owns shared admission before preflight and blocks both actual upload forms',async()=>{
 const f=fixture(),pending=f.c.finalSubmitPublicNewHirePacket();let cloudChecks=0;
 vm.runInContext(forms,f.c);f.c.requireCloudConnection=()=>{cloudChecks++;return false;};
 await f.c.saveNewHireCertUploads();await f.c.saveNewHirePayrollIdUploads();
 await preflight(f);await finish(f,pending);
 assert.equal(cloudChecks,0,'upload forms must stop before any admission-side work');assert.equal(f.c.publicIntakeUploadInProgress,false);
});

test('double final Submit performs one read and one write and keeps original owner',async()=>{
 const f=fixture(),first=f.c.finalSubmitPublicNewHirePacket(),second=f.c.finalSubmitPublicNewHirePacket();
 const readCount=f.reads.length;for(const r of f.reads)r.resolve(reply);await flush();
 const writeCount=f.writes.length;for(const w of f.writes)w.resolve({data:{submitted:true}});await Promise.all([first,second]);
 assert.equal(readCount,1);assert.equal(writeCount,1);assert.equal(f.c.publicIntakeUploadInProgress,false);
});

for(const failure of [false,true])for(const change of ['page-user','firebase-user'])test('outer submit '+change+' replacement after helper settlement suppresses stale '+(failure?'error':'success'),async()=>{
 const f=fixture(),original=f.c.savePublicIntakeAction;
 f.c.savePublicIntakeAction=async(...args)=>{try{return await original(...args);}finally{if(change==='page-user')f.c.currentUser={uid:'same-user'};else f.c.auth.currentUser={uid:'same-user'};}};
 const pending=f.c.finalSubmitPublicNewHirePacket();await preflight(f);await finish(f,pending,failure);
 noSuccess(f);assert.deepEqual(f.messages,[]);assert.equal(f.c.publicIntakeUploadInProgress,false);assert.equal(f.node('public-final-submit-btn').disabled,false);
});

for(const mode of ['read-failure','missing','write-failure','success','stale-read'])test('final submit releases its own admission after '+mode,async()=>{
 const f=fixture();if(mode==='missing')f.c.publicNewHireRequiredMessage=()=> 'Finish the missing form.';
 const pending=f.c.finalSubmitPublicNewHirePacket();const acquired=f.c.publicIntakeUploadInProgress;
 if(mode==='stale-read')f.switch();
 if(mode==='read-failure')f.reads[0].reject(Error('PRIVATE'));else await preflight(f);
 await finish(f,pending,mode==='write-failure');
 assert.equal(acquired,true);assert.equal(f.c.publicIntakeUploadInProgress,false);
 if(mode!=='success')noSuccess(f);
});
