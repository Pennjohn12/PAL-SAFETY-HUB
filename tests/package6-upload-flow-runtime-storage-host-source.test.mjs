import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildUploadCopyMethodHostSource} from '../tools/package6-upload-flow-runtime-storage-host-source.mjs';
const sha=value=>createHash('sha256').update(value).digest('hex');
test('copy method child parses UNLINKED with fresh scope and same native load/network protections',()=>{
  const b=buildUploadCopyMethodHostSource(),s=b.files['package6-upload-flow-runtime-storage-method-check.mjs'];
  const module=new vm.SourceTextModule(s);assert.equal(module.status,'unlinked');assert.equal(b.manifest.executionReady,false);
  assert.match(s,/pal-p6-upload-copy-method-sdk-r01/);assert.match(s,/--approved-p6-upload-copy-method-sdk/);
  assert.match(s,/qualifyUploadCopyMethod\(\{apps,storage,Timestamp:firestore.Timestamp/);
  assert.doesNotMatch(s,/qualifyUploadNativeProviders|load\('firebase-functions\/v2\/https'\)/);
  assert.ok(s.indexOf('installNativeSdkNetworkDeny(slots)')<s.indexOf("stage='SDK'"));assert.match(s,/sourceGuard.postflight\(\)/);
  assert.match(s,/request:'supports-color'/);assert.match(s,/request:'\.\.\/\.\.\/package.json'/);
  for(const row of b.manifest.files)assert.equal(row.sha256,sha(b.files[row.path]));
});
test('derived supervisor pins new closure and retains bounds, one-attempt evidence and shutdown proof',()=>{
  const b=buildUploadCopyMethodHostSource(),r=b.files['package6-upload-flow-runtime-storage-method-run.ps1'],p=b.files['package6-upload-flow-runtime-storage-method-proof.ps1'];
  for(const row of b.manifest.sources){assert.match(r,new RegExp(row.sha256));assert.ok(r.includes(String(row.bytes)));}
  assert.match(r,/ApprovedP6UploadCopyMethodSdkCheck/);assert.match(r,/Require-Absent \$root/);assert.match(r,/FileMode\]::CreateNew/);assert.match(r,/Flush\(\$true\)/);
  assert.match(r,/COPY_CASES_2/);assert.match(r,/NO_STORAGE_RPC/);assert.match(r,/Require-ReviewSources;Require-ExactWorkspaceAcl/);
  assert.match(p,/120000/);assert.match(p,/30000/);assert.match(p,/Confirm-P6ProviderProcessAbsent/);
  assert.doesNotMatch(r,/Remove-Item|Start-Sleep/);
});
test('original child, proof or supervisor drift cannot produce a replacement host',()=>{
  for(const altered of ['package6-upload-provider-check.mjs','package6-upload-provider-sdk-run.ps1','package6-upload-provider-process-proof.ps1']){
    assert.throws(()=>buildUploadCopyMethodHostSource(name=>{const data=fs.readFileSync(new URL('../tools/'+name,import.meta.url));return name===altered?Buffer.concat([data,Buffer.from('drift')]):data;}),/P6_COPY_HOST_SOURCE_DENIED/);
  }
});

test('saved child/proof/supervisor bytes match the reviewed generated candidate exactly',()=>{
  const b=buildUploadCopyMethodHostSource();
  for(const row of b.manifest.files){const bytes=fs.readFileSync(new URL('../tools/'+row.path,import.meta.url));assert.equal(bytes.length,row.bytes,row.path);assert.equal(sha(bytes),row.sha256,row.path);}
});
