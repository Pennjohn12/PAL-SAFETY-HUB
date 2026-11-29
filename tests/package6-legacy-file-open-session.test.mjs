// Actual saved-page legacy opener, isolated VM and synthetic ports only. No SDK/browser evidence.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const start=page.indexOf('  async function openNewHireStoredFile(encodedPath) {');
const end=page.indexOf('  function uploadNewHireFileResumable(',start);
assert.ok(start>0&&end>start);
function fixture(){
 const links=[],opened=[],messages=[],errors=[]; let release;
 const gate=new Promise(resolve=>release=resolve);
 const popup={opener:{},closed:false,location:{replace:url=>opened.push(url)},close(){this.closed=true;}};
 let windows=0;
 const c=vm.createContext({currentUser:{uid:'office-A'},auth:{currentUser:{uid:'office-A'}},
  employeeCenterAuthGeneration:0,sensitiveVaultDownloadGeneration:0,currentNewHireReviewId:'intake-A',isOfficeRole:()=>true,
  document:{getElementById:()=>({classList:{contains:()=>true}})},
  storage:{},ref:(_s,path)=>({path}),getDownloadURL:async ref=>{links.push(ref.path);await gate;return 'https://example.invalid/private';},
  window:{open:()=>{windows++;return popup;}},toast:m=>messages.push(m),console:{error:(...args)=>errors.push(args)}});
 vm.runInContext(page.slice(start,end),c);
 return {c,links,opened,messages,errors,popup,release,get windows(){return windows;},run:(path='newHireIntakes/intake-A/certs/synthetic.pdf')=>c.openNewHireStoredFile(encodeURIComponent(path))};
}
test('legacy opener withholds URL after same-UID auth replacement',async()=>{
 const x=fixture(),pending=x.run();assert.equal(x.links.length,1);
 x.c.auth.currentUser={uid:'office-A'};x.release();await pending;
 assert.equal(x.opened.length,0);assert.equal(x.popup.closed,true);
});
test('legacy opener refuses non-Office caller before requesting URL',async()=>{
 const x=fixture();x.c.isOfficeRole=()=>false;x.release();await x.run();
 assert.equal(x.links.length,0);assert.equal(x.windows,0);
});
for(const change of ['logout','page-account','generation','role','intake','close','review-epoch']) test('legacy opener closes stale popup after '+change,async()=>{
 const x=fixture(),pending=x.run();assert.equal(x.links.length,1);
 if(change==='logout'){x.c.currentUser=null;x.c.auth.currentUser=null;}
 if(change==='page-account')x.c.currentUser={uid:'office-A'};
 if(change==='generation')++x.c.employeeCenterAuthGeneration;
 if(change==='role')x.c.isOfficeRole=()=>false;
 if(change==='intake')x.c.currentNewHireReviewId='intake-B';
 if(change==='close')x.c.document.getElementById=()=>({classList:{contains:()=>false}});
 if(change==='review-epoch')++x.c.sensitiveVaultDownloadGeneration;
 x.release();await pending;assert.equal(x.opened.length,0);assert.equal(x.popup.closed,true);assert.equal(x.messages.length,0);
});
test('unchanged Office session opens exactly one synthetic URL without an opener',async()=>{
 const x=fixture(),pending=x.run();x.release();await pending;
 assert.equal(x.links.length,1);assert.deepEqual(x.opened,['https://example.invalid/private']);assert.equal(x.popup.opener,null);
});
test('blocked popup does not request a reusable private URL',async()=>{
 const x=fixture();x.c.window.open=()=>null;x.release();await x.run();assert.equal(x.links.length,0);assert.equal(x.messages.length,1);
});
test('malformed encoded path is handled without throwing or requesting storage',async()=>{
 const x=fixture();x.release();await x.c.openNewHireStoredFile('%ZZ');assert.equal(x.links.length,0);assert.equal(x.windows,0);assert.equal(x.messages.length,1);
});
test('missing path does not open a window or request storage',async()=>{
 const x=fixture();x.release();await x.run('');assert.equal(x.links.length,0);assert.equal(x.windows,0);
});
for(const stale of [false,true]) test('storage rejection closes popup and suppresses sensitive errors; stale='+stale,async()=>{
 const x=fixture();let reject;
 x.c.getDownloadURL=()=>new Promise((_resolve,r)=>reject=r);
 const pending=x.run();if(stale)++x.c.employeeCenterAuthGeneration;
 reject(new Error('synthetic-private-token'));await pending;
 assert.equal(x.popup.closed,true);assert.equal(x.opened.length,0);assert.equal(x.errors.length,0);assert.equal(x.messages.length,stale?0:1);
 assert.ok(x.messages.every(m=>!m.includes('synthetic-private-token')));
});
test('popup closure failure cannot leak a stale result or escape',async()=>{
 const x=fixture();x.popup.close=()=>{throw new Error('closed elsewhere');};const pending=x.run();
 ++x.c.employeeCenterAuthGeneration;x.release();await pending;assert.equal(x.opened.length,0);assert.equal(x.messages.length,0);
});
for(const change of ['auth-missing','uid-mismatch','intake-missing','modal-closed']) test('legacy opener fails closed before lookup: '+change,async()=>{
 const x=fixture();
 if(change==='auth-missing')x.c.auth.currentUser=null;
 if(change==='uid-mismatch')x.c.auth.currentUser={uid:'other'};
 if(change==='intake-missing')x.c.currentNewHireReviewId=null;
 if(change==='modal-closed')x.c.document.getElementById=()=>null;
 x.release();await x.run();assert.equal(x.links.length,0);assert.equal(x.windows,0);
});
