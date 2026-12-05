import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildP6PrivateMetadataQualification} from '../tools/package6-storage-metadata-private-qualification-source.mjs';
import {P6_METADATA_SUPERVISOR_INPUTS} from '../tools/package6-storage-metadata-supervisor-qualification-source.mjs';
import {P6_PRIVATE_METADATA_RUNTIME as P} from '../tools/package6-storage-metadata-private-runtime.mjs';
const inputs=()=>Object.fromEntries(P6_METADATA_SUPERVISOR_INPUTS.map(p=>[p.path,fs.readFileSync(new URL('../'+p.path,import.meta.url))]));
test('new private-copy and supervisor source parses unlinked, preserves strict guard, and never touches r01',()=>{
  const b=buildP6PrivateMetadataQualification(inputs());
  new vm.Script(b.preparation);new vm.Script(b.javascript); // PARSE ONLY
  assert.equal(b.executionReady,false);assert.equal(b.runtimeAdopted,false);
  assert.equal(b.credentialOperations,0);assert.equal(b.metadataOperations,0);
  assert.equal(b.commandSha256,createHash('sha256').update(b.command).digest('hex'));
  assert.ok(Buffer.byteLength(b.command)<=65536);
  assert.ok(b.command.includes(') && exec -c '+P.target));
  assert.ok(!b.javascript.includes('/pal-p6-storage-target-metadata-r01'));
  assert.ok(!b.javascript.includes(P.source));
  assert.match(b.preparation,/result.status!=='COPY_VERIFIED_ONLY'/);
  assert.doesNotMatch(b.preparation,/\.(?:chmod\w*|unlink\w*|rmSync|spawn\w*|execSync)\s*\(/);
  const files=JSON.parse(/const files=(\[.*\]);\n/.exec(b.javascript)[1]);
  assert.equal(files.length,5);
  for(const row of files){const bytes=Buffer.from(row.base64,'base64');assert.equal(bytes.length,row.bytes);assert.equal(createHash('sha256').update(bytes).digest('hex'),row.sha256);assert.ok(row.path.startsWith(b.root+'/'));new vm.SourceTextModule(bytes.toString());}
  const adapter=Buffer.from(files.find(f=>f.path.endsWith('/linux-ports.mjs')).base64,'base64').toString();
  assert.ok(adapter.includes(P.target));assert.ok(!adapter.includes(P.source));
  assert.match(adapter,/runtimeRoot.mode&0o7777/);assert.match(adapter,/a.mode&0o022n/);
  assert.match(adapter,/attempt:'r02'/);assert.match(b.javascript,/result.processGroupAbsent!==true/);
  assert.match(b.javascript,/result.primary!=='WORKER_DEADLINE'/);
});
test('changed or missing candidate inputs cannot generate a replacement execution route',()=>{
  for(const p of P6_METADATA_SUPERVISOR_INPUTS){const s=inputs();s[p.path]=Buffer.concat([s[p.path],Buffer.from(' ')]);assert.throws(()=>buildP6PrivateMetadataQualification(s),/P6_QUAL_SOURCE/);}
  const s=inputs();delete s[P6_METADATA_SUPERVISOR_INPUTS[0].path];assert.throws(()=>buildP6PrivateMetadataQualification(s),/P6_QUAL_SOURCE/);
});
test('two exact shell-quoted source phases roundtrip without executing a shell or generated code',()=>{
  const b=buildP6PrivateMetadataQualification(inputs());
  const first=' --input-type=module -e ',split="') && exec -c "+P.target+' --input-type=module -e ';
  const start=b.command.indexOf(first)+first.length,mid=b.command.indexOf(split,start);
  assert.ok(mid>start);
  const quotedPreparation=b.command.slice(start,mid+1),quotedQualifier=b.command.slice(mid+split.length,-5);
  const decode=s=>{assert.equal(s[0],"'");assert.equal(s.at(-1),"'");return s.slice(1,-1).replaceAll("'\\''","'");};
  assert.equal(decode(quotedPreparation),b.preparation);assert.equal(decode(quotedQualifier),b.javascript);
});
