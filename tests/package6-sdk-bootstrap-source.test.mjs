import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {gzipSync,gunzipSync} from 'node:zlib';
import {observeP6SDKBootstrap,buildP6SDKBootstrapObservation,P6_SDK_BOOTSTRAP_PINS as P} from '../tools/package6-sdk-bootstrap-source.mjs';
function fixture(){
  const rows=new Map(),data=new Map(),reads=[];
  const stat=(kind,size)=>({uid:0n,mode:kind==='link'?0o777n:0o755n,size:BigInt(size),ino:1n,dev:1n,mtimeNs:1n,ctimeNs:1n,isFile:()=>kind==='file',isDirectory:()=>kind==='dir',isSymbolicLink:()=>kind==='link'});
  for(const p of ['/usr','/usr/lib','/usr/lib/google-cloud-sdk','/usr/lib/google-cloud-sdk/bin','/usr/lib/google-cloud-sdk/lib','/usr/bin'])rows.set(p,stat('dir',1));
  for(const p of ['/bin','/bin/sh'])rows.set(p,stat('link',1));
  for(const [p,size]of [[P.entry,P.entryBytes],[P.python,P.pythonBytes],['/usr/bin/dash',100],['/usr/bin/readlink',100],['/usr/bin/dirname',100]]){rows.set(p,stat('file',size));data.set(p,{byteLength:size});}
  for(const [p,b]of [['/usr/lib/google-cloud-sdk/VERSION',Buffer.from('555.0.0\n')],['/usr/lib/google-cloud-sdk/lib/gcloud.py',Buffer.from('# SYNTHETIC SOURCE ONLY\n')]]){rows.set(p,stat('file',b.length));data.set(p,b);}
  const io={lstatSync:p=>{if(!rows.has(p))throw 0;return {...rows.get(p)};},realpathSync:p=>p==='/bin'?'/usr/bin':p==='/bin/sh'?'/usr/bin/dash':p,readFileSync:p=>{reads.push(p);if(!data.has(p))throw 0;return data.get(p);}};
  return {rows,data,reads,io,options:{io,compress:gzipSync,hash:b=>b===data.get(P.entry)?P.entryHash:b===data.get(P.python)?P.pythonHash:'a'.repeat(64)}};
}
test('finite named bootstrap bundle collects code as data, never selected-interpreter or execution proof',()=>{
  const f=fixture(),r=observeP6SDKBootstrap(f.options);assert.equal(r.status,'BOOTSTRAP_FILES_ONLY');assert.equal(r.files.length,7);
  assert.equal(r.files.filter(v=>Object.hasOwn(v,'sourceGzipBase64')).length,1);assert.equal(r.files.at(-1).compression,'gzip');assert.equal(gunzipSync(Buffer.from(r.files.at(-1).sourceGzipBase64,'base64'),{maxOutputLength:32768}).toString(),'# SYNTHETIC SOURCE ONLY\n');
  assert.equal(r.executed,false);assert.equal(r.toolchainQualified,false);assert.equal(r.selectedInterpreterEstablished,false);
});
test('pinned entry drift, unexpected links/owners, oversized source and parent races stop without broadening',()=>{
  for(const [change,stage]of [[f=>f.options.hash=()=> 'bad','GCLOUD_PIN'],[f=>f.io.realpathSync=p=>p==='/bin'?'/usr/bin':p==='/bin/sh'?'/tmp/sh':p,'SHELL_LINK'],
    [f=>f.rows.get('/usr/bin/readlink').uid=1000n,'READLINK'],[f=>f.rows.get('/usr/lib/google-cloud-sdk/lib/gcloud.py').size=32769n,'PY_MAIN'],
    [f=>{const read=f.io.readFileSync;f.io.readFileSync=p=>{const b=read(p);if(p.endsWith('gcloud.py'))f.rows.get('/usr/lib').ino++;return b;};},'DIR_STABLE']]){
    const f=fixture();change(f);const r=observeP6SDKBootstrap(f.options);assert.equal(r.status,'PARTIAL_OR_DENIED');assert.equal(r.stage,stage);assert.equal(r.toolchainQualified,false);assert.equal(r.files.some(row=>Object.hasOwn(row,'sourceGzipBase64')),false);
  }
});
test('bundle command parses and quotes only; no tool/interpreter/credential/API invocation or write',()=>{
  const b=buildP6SDKBootstrapObservation();new vm.Script(b.javascript);const q=b.command.slice(b.command.indexOf(" -e '")+5,-6);assert.equal(q.replaceAll("'\\''","'"),b.javascript);
  assert.equal(b.executionReady,false);assert.ok(b.commandBytes<16384);assert.doesNotMatch(b.javascript,/\.(?:spawn\w*|exec\w*|write\w*|chmod\w*|mkdir\w*|fetch)\s*\(/);
  assert.doesNotMatch(b.javascript,/\.config\/gcloud|print-access-token|\/virtenv/);
});
