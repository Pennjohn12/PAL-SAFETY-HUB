// Actual saved-page functions with built-in crypto and synthetic DOM/Auth/file
// ports only. No real backup, SDK, browser, network, download or cloud access.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash,webcrypto} from 'node:crypto';
const html=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const functions=html.slice(html.indexOf('  async function backupSha256('),html.indexOf('  async function saveEmailAccessGrant('));
assert.ok(functions.length>0&&functions.length<15000);
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};
const fileFor=(mutate=null)=>{
  const snapshot={app:'PAL Safety Hub',type:'manual-admin-backup-snapshot',schemaVersion:2,
    data:{projects:[{fieldForms:[{private:'never rendered'}],reports:[]}],employees:[],newHireIntakes:[],users:[],userAccessGrants:[],auditLogs:[]}};
  if(mutate)mutate(snapshot);snapshot.integrity={algorithm:'SHA-256',sha256:createHash('sha256').update(JSON.stringify(snapshot)).digest('hex')};
  const text=JSON.stringify(snapshot);return {size:Buffer.byteLength(text),name:'private-filename-never-displayed.json',text:async()=>text};
};
function fixture(){
  const calls={forbidden:0,file:0},messages=[],elements={};
  for(const id of ['backup-export-btn','backup-export-status','backup-verify-file','backup-verify-result']){
    let value='';elements[id]={style:{},disabled:false,value:'chosen-file'};
    Object.defineProperties(elements[id],{textContent:{get:()=>value,set:v=>{value=v;}},innerHTML:{get:()=>value,set:v=>{value=v;}}});
  }
  const forbidden=()=>{calls.forbidden++;throw Error('UNEXPECTED_CLOUD_OR_DOWNLOAD');};
  const sandbox={document:{getElementById:id=>elements[id],createElement:forbidden,body:{appendChild:forbidden}},toast:v=>messages.push(v),
    auth:{currentUser:{uid:'admin-A'}},currentUser:{uid:'admin-A'},isAdminRole:()=>true,crypto:webcrypto,TextEncoder,
    esc:v=>String(v).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;'),prettyFieldLabel:v=>v,
    getDocs:forbidden,getDoc:forbidden,collection:forbidden,query:forbidden,doc:forbidden,db:new Proxy({},{get:forbidden}),
    logAuditEvent:forbidden,requireCloudConnection:forbidden,Blob:forbidden,URL:{createObjectURL:forbidden,revokeObjectURL:forbidden},setTimeout:forbidden};
  vm.createContext(sandbox);vm.runInContext('let backupVerificationGeneration=0;\n'+functions,sandbox);
  return {sandbox,calls,messages,elements,result:()=>elements['backup-verify-result'].innerHTML,
    check:file=>sandbox.verifyBackupSnapshotFile(file),reset:()=>sandbox.resetLocalBackupVerification(),
    switch:uid=>{sandbox.auth.currentUser=uid?{uid}:null;sandbox.currentUser=uid?{uid}:null;sandbox.resetLocalBackupVerification();}};
}
test('retired browser exporter denies direct calls across role and DOM failures with zero reads writes or downloads',async()=>{
  for(const kind of ['admin','not-admin','broken-dom','broken-toast']){
    const f=fixture();f.sandbox.isAdminRole=()=>{throw Error('ROLE_MUST_NOT_REENABLE_EXPORT');};
    if(kind==='not-admin')f.sandbox.auth.currentUser=null;
    if(kind==='broken-dom')f.sandbox.document.getElementById=()=>{throw Error('private DOM');};
    if(kind==='broken-toast')f.sandbox.toast=()=>{throw Error('private toast');};
    const result=await f.sandbox.exportAdminDataSnapshot();assert.equal(result.status,'unavailable');assert.ok(Object.isFrozen(result));assert.equal(f.calls.forbidden,0);
  }
});
test('backup source retires full export and unused fetch helpers without changing verification and ordinary form hooks',()=>{
  const block=html.slice(html.indexOf('<div class="tab-pane" id="main-backup-export">'),html.indexOf('<div class="tab-pane" id="main-integrations">'));
  assert.match(block,/id="backup-export-btn"[^>]*disabled[^>]*>Browser Export Unavailable/);
  assert.doesNotMatch(block,/onclick="exportAdminDataSnapshot|Ready to export|Download this snapshot|Cloud recovery protection is active/);
  assert.match(block,/server-controlled backup and restore remain required/);assert.match(block,/historical configuration notes/);
  assert.doesNotMatch(html,/function backupCollection\(|function backupPlainValue\(|await backupCollection\(/);
  assert.match(html,/window\.exportAdminDataSnapshot = exportAdminDataSnapshot/);
  assert.match(html,/onAuthStateChanged\(auth, async user => \{[\s\S]*?clearMyEmployeeCenterPrivateState\(\);\s*resetLocalBackupVerification\(\)/);
  assert.match(html,/async function doLogout\(\) \{[\s\S]*?clearMyEmployeeCenterPrivateState\(\);\s*resetLocalBackupVerification\(\)/);
  assert.doesNotMatch(functions,/logAuditEvent|fetch\(|getDocs\(|getDoc\(|createObjectURL|new Blob|console\./);
  for(const name of ['loadProjectFieldForms','saveProjectNotes','loadSafetyRecordFieldForms','editSelectedTicket','saveExtraWorkTicket'])assert.ok(html.includes('function '+name+'('));
});
test('retained file check uses actual SHA256 locally and never certifies source authenticity completeness or restore readiness',async()=>{
  const f=fixture();await f.check(fileFor());assert.match(f.result(),/Local Checksum Matches/);
  assert.match(f.result(),/does not prove source authenticity, completeness, authorization or recovery readiness/);
  assert.doesNotMatch(f.result(),/private-filename|never rendered|Backup Verified|<span[^>]*>Valid/);assert.equal(f.calls.forbidden,0);
  // Anyone can recompute an unsigned checksum. Matching it must not be called
  // authenticity or authorize upload/restore/cloud access.
  await f.check(fileFor(s=>{s.data.employees=[{private:'changed'}];}));assert.match(f.result(),/Local Checksum Matches/);
  assert.equal(f.calls.forbidden,0);assert.equal(f.elements['backup-verify-file'].value,'');
});
test('file check rejects invalid headers checksums oversized input and arbitrary provider errors with fixed output',async()=>{
  const f=fixture();let textReads=0;
  await f.check({size:100*1024*1024+1,text:()=>{textReads++;throw Error('must not read');}});assert.equal(textReads,0);assert.match(f.result(),/100 MB/);
  for(const text of ['{}','not json',JSON.stringify({app:'PAL Safety Hub',type:'manual-admin-backup-snapshot',schemaVersion:2,data:{projects:[]},integrity:{algorithm:'SHA-256',sha256:'0'.repeat(64)}})]){
    await f.check({size:Buffer.byteLength(text),text:async()=>text});assert.match(f.result(),/Local Check Failed/);assert.doesNotMatch(f.result(),/Local Checksum Matches/);
  }
  const hostile={};Object.defineProperty(hostile,'message',{get(){throw Error('private getter');}});
  for(const error of [Error('private token/path'),hostile]){await f.check({size:1,text:async()=>{throw error;}});
    assert.match(f.result(),/Selected backup could not be checked/);assert.doesNotMatch(f.result(),/private/);}
  f.sandbox.crypto={subtle:{digest:async()=>{throw Error('private crypto');}}};await f.check(fileFor());assert.doesNotMatch(f.result(),/private crypto/);assert.equal(f.calls.forbidden,0);
});
test('local file reads and digest replies from an old account never clear or replace a newer account check',{timeout:2000},async()=>{
  for(const phase of ['file','digest'])for(const rejected of [false,true]){
    const f=fixture(),pending=deferred(),entered=deferred(),file=fileFor();
    if(phase==='digest')f.sandbox.crypto={subtle:{digest:()=>{entered.resolve();return pending.promise;}}};
    const old=f.check(phase==='file'?{...file,text:()=>{entered.resolve();return pending.promise;}}:file);await entered.promise;
    f.switch('admin-B');f.sandbox.crypto=webcrypto;await f.check(fileFor(s=>{s.data.employees=[{},{}];}));const shown=f.result(),notices=f.messages.length;
    if(rejected)pending.reject(Error('private old account'));else pending.resolve(phase==='file'?await file.text():new ArrayBuffer(32));
    await old;assert.equal(f.result(),shown);assert.equal(f.messages.length,notices);assert.equal(f.calls.forbidden,0);
    f.switch(null);assert.equal(f.result(),'');assert.equal(f.elements['backup-verify-result'].style.display,'none');
  }
});
test('unauthorized local file checks clear old metadata and read no selected file',async()=>{
  for(const kind of ['not-admin','signed-out','stale-profile']){
    const f=fixture();await f.check(fileFor());let reads=0;
    if(kind==='not-admin')f.sandbox.isAdminRole=()=>false;
    if(kind==='signed-out')f.sandbox.auth.currentUser=null;
    if(kind==='stale-profile')f.sandbox.currentUser={uid:'other-admin'};
    await f.check({size:1,text:async()=>{reads++;return '{}';}});assert.equal(reads,0);assert.equal(f.result(),'');assert.equal(f.calls.forbidden,0);
  }
});
