// Parse/source-diff checks only. Never link/evaluate the child or invoke PS.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildDocumentProviderR03} from '../tools/package6-document-provider-r03-source.mjs';
import {buildDocumentProviderR04} from '../tools/package6-document-provider-r04-source.mjs';
const sha=value=>createHash('sha256').update(value).digest('hex');
const read=name=>fs.readFileSync(new URL('../tools/'+name,import.meta.url));
const b=buildDocumentProviderR04();
test('fresh create-only candidate is pinned to exact generated files and an unlinked eleven-route child',()=>{
  const module=new vm.SourceTextModule(b.child);assert.equal(module.status,'unlinked');
  assert.equal(b.manifest.bundleSha256,'0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7');
  assert.equal(b.manifest.files.length,44);assert.equal(b.manifest.routes,11);
  for(const key of ['approved','executed','rootCreated','attemptMarkerCreated'])assert.equal(b.manifest[key],false);
  for(const [key,suffix]of[['child','check.mjs'],['proof','proof.ps1'],['runner','run.ps1']]){
    const bytes=read('package6-document-provider-r04-'+suffix);
    assert.equal(bytes.length,b.manifest[key+'Bytes']);assert.equal(sha(bytes),b.manifest[key+'Sha256']);
  }
  for(const pin of b.manifest.extraPins){const bytes=fs.readFileSync(new URL('../'+pin.path,import.meta.url));
    assert.equal(bytes.length,pin.bytes);assert.equal(sha(bytes),pin.sha256);assert.ok(b.runner.includes(pin.sha256));}
});
test('successor child changes only fresh root from current reviewed generation; consumed r03 artifacts stay exact',()=>{
  const base=buildDocumentProviderR03();
  assert.equal(b.child,base.child.replace("pal-p6-document-provider-sdk-r03';","pal-p6-document-provider-sdk-r04';"));
  assert.equal(b.proof,base.proof.replace("pal-p6-document-provider-sdk-r03'","pal-p6-document-provider-sdk-r04'").replace('# Fresh document r03 proposal:','# Fresh document r04 proposal:'));
  const old={
    'package6-document-provider-r03-check.mjs':'34614ca7e95006f3467cfd8c0bc6d4e1cd6e3d1a775eb2a41bbe71e3283a2bc6',
    'package6-document-provider-r03-proof.ps1':'24a73e5f2945b7eccfe29781f2e413e3e1ff0e73b26ea2da8f2552cd66ad05c4',
    'package6-document-provider-r03-run.ps1':'da3f734e05ff5be3da5af45d093ae468a112d9f7329fa9582d35fef8830237f2'};
  for(const[name,pin]of Object.entries(old))assert.equal(sha(read(name)),pin);
  assert.ok(b.child.includes('qualifyDocumentInitiationNativeProviders'));
  assert.ok(b.child.includes('IDENTITY_EXCLUDED_LIMIT'));
});
test('fresh one-attempt supervisor retains all guards, tool bounds and independent process proof',()=>{
  assert.match(b.runner,/ApprovedP6DocumentProviderSdkCheck.*ApprovedP6PowerShellCandidate/);
  assert.ok(b.runner.includes('package6-document-provider-r04-run.ps1'));assert.ok(b.runner.includes('Require-Absent $root'));
  assert.match(b.runner,/FileMode\]::CreateNew/);assert.match(b.proof,/Confirm-P6ProviderProcessAbsent/);
  assert.ok(b.proof.includes("$limit=if($Phase -ceq 'SOURCE'){120000}else{30000}"));
  assert.equal(b.manifest.sourceBytesPerStream,1048576);assert.equal(b.manifest.sdkBytesPerStream,65536);
  assert.equal((b.runner.match(/Require-OwnedFile \$hostFile 301360/g)||[]).length,2);
  assert.equal((b.runner.match(new RegExp(b.manifest.proofSha256,'g'))||[]).length,2);
  assert.ok(b.runner.includes(b.manifest.childSha256));assert.ok(b.runner.includes(b.manifest.extraPins.at(-1).sha256));
  // Validate every repo-file hash declared by the generated supervisor without
  // invoking its source phase, loader, ACL/workspace or process helpers.
  let count=0;
  for(const match of b.runner.matchAll(/Require-OwnedFile \(Join-Path \$repo '([^']+)'\) (\d+) '([a-f0-9]{64})'/g)){
    const bytes=fs.readFileSync(new URL('../'+match[1].replaceAll('\\','/'),import.meta.url));
    assert.equal(bytes.length,Number(match[2]),match[1]);assert.equal(sha(bytes),match[3],match[1]);count++;
  }
  assert.ok(count>=60);
});
test('changed reviewed predecessor inputs refuse generation without probing installed SDKs',()=>{
  for(const name of ['package6-document-provider-r03-source.mjs',...Object.keys(b.manifest.basePins)]){
    assert.throws(()=>buildDocumentProviderR04(n=>n===name?Buffer.concat([read(n),Buffer.from('\n')]):read(n)));
  }
});
