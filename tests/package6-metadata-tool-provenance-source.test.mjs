import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {observeP6MetadataToolFiles,buildP6MetadataToolProvenanceObservation,P6_METADATA_TOOL_OBSERVATION as P} from '../tools/package6-metadata-tool-provenance-source.mjs';
function fixture(){
  const rows=new Map(),reads=[];const stat=(kind,size=1n)=>({uid:0n,mode:kind==='link'?0o777n:0o755n,size,ino:1n,dev:1n,mtimeNs:1n,ctimeNs:1n,isDirectory:()=>kind==='dir',isFile:()=>kind==='file',isSymbolicLink:()=>kind==='link'});
  for(const p of ['/usr','/usr/lib','/usr/lib/google-cloud-sdk','/usr/lib/google-cloud-sdk/bin','/usr/bin'])rows.set(p,stat('dir'));
  rows.set(P.gcloud,stat('file',BigInt(P.gcloudBytes)));rows.set(P.python,stat('link'));rows.set('/usr/bin/python3.12',stat('file',42n));
  const source={byteLength:P.gcloudBytes,toString:encoding=>{assert.equal(encoding,'base64');return 'SYNTHETIC_BASE64';}},binary={byteLength:42};
  const io={lstatSync:p=>{if(!rows.has(p))throw 0;return {...rows.get(p)};},realpathSync:p=>p===P.python?'/usr/bin/python3.12':p,
    readFileSync:p=>{reads.push(p);return p===P.gcloud?source:binary;}};
  return {rows,reads,io,source,binary,options:{io,hash:b=>b===source?P.gcloudSha256:'a'.repeat(64)}};
}
test('fixed file observation discloses only known entry source and never claims selected interpreter or execution',()=>{
  const f=fixture(),r=observeP6MetadataToolFiles(f.options);assert.equal(r.status,'TOOL_FILES_OBSERVED_ONLY');assert.equal(r.gcloud.sourceBase64,'SYNTHETIC_BASE64');
  assert.equal(r.python.executed,false);assert.equal(r.selectedInterpreterEstablished,false);assert.equal(r.toolchainQualified,false);assert.deepEqual(f.reads,[P.gcloud,'/usr/bin/python3.12']);
  const changed=fixture();changed.options.hash=()=> 'b'.repeat(64);const other=observeP6MetadataToolFiles(changed.options);assert.equal(other.gcloud.knownEntry,false);assert.equal(Object.hasOwn(other.gcloud,'sourceBase64'),false);
});
test('unsafe ownership/mode, unexpected canonical path, oversized file and link races refuse',()=>{
  for(const change of [f=>f.rows.get('/usr/lib').mode=0o777n,f=>f.rows.get(P.gcloud).uid=1000n,f=>f.rows.get(P.gcloud).size=65537n,
    f=>f.rows.get(P.python).isSymbolicLink=()=>false,f=>f.io.realpathSync=p=>p===P.python?'/tmp/python':p,
    f=>{const read=f.io.readFileSync;f.io.readFileSync=p=>{const b=read(p);f.rows.get(P.python).ctimeNs++;return b;};}]){
    const f=fixture();change(f);assert.equal(observeP6MetadataToolFiles(f.options).status,'DENIED');
  }
});
test('source command parses and quotes without running scripts, network, credentials or files writes',()=>{
  const b=buildP6MetadataToolProvenanceObservation();new vm.Script(b.javascript);
  const quoted=b.command.slice(b.command.indexOf(" -e '")+5,-6);assert.equal(quoted.replaceAll("'\\''","'"),b.javascript);
  assert.equal(b.executionReady,false);assert.ok(b.commandBytes<16384);
  assert.doesNotMatch(b.javascript,/\.(?:spawn\w*|exec\w*|write\w*|chmod\w*|mkdir\w*|fetch)\s*\(/);
  assert.doesNotMatch(b.javascript,/print-access-token|\.config\/gcloud|GOOGLE_APPLICATION_CREDENTIALS/);
});
