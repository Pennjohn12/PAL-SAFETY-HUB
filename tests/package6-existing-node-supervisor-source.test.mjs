import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildP6ExistingNodeSupervisorQualification} from '../tools/package6-existing-node-supervisor-source.mjs';
import {P6_METADATA_SUPERVISOR_INPUTS} from '../tools/package6-storage-metadata-supervisor-qualification-source.mjs';
import {P6_EXISTING_PRIVATE_NODE as P} from '../tools/package6-existing-private-node-check.mjs';
const input=()=>Object.fromEntries(P6_METADATA_SUPERVISOR_INPUTS.map(p=>[p.path,fs.readFileSync(new URL('../'+p.path,import.meta.url))]));
test('new Node22 source uses exact current admitted policies, strict runtime guards and distinct fresh root',()=>{
  const b=buildP6ExistingNodeSupervisorQualification(input());new vm.Script(b.javascript);
  assert.equal(b.credentialOperations,0);assert.equal(b.metadataOperations,0);assert.equal(b.executionReady,false);
  assert.ok(b.commandBytes<=65536);assert.equal(b.commandSha256,createHash('sha256').update(b.command).digest('hex'));
  assert.ok(b.command.includes('exec -c '+P.node));assert.ok(b.javascript.includes(P.sha256));
  assert.doesNotMatch(b.javascript,/v26\.13|150319296|pal-p6-storage-target-metadata-r01/);
  const files=JSON.parse(/const files=(\[.*\]);\n/.exec(b.javascript)[1]);assert.equal(files.length,5);
  for(const f of files){const bytes=Buffer.from(f.base64,'base64');assert.equal(f.bytes,bytes.length);assert.equal(f.sha256,createHash('sha256').update(bytes).digest('hex'));assert.ok(f.path.startsWith(b.root+'/'));new vm.SourceTextModule(bytes.toString());}
  const adapter=Buffer.from(files.find(f=>f.path.endsWith('/linux-ports.mjs')).base64,'base64').toString();
  assert.match(adapter,/a.mode&0o022n/);assert.match(adapter,/s.mode&0o7777/);assert.match(adapter,/attempt:'node22-r01'/);
  assert.ok(adapter.includes(P.node));assert.match(b.javascript,/a.mode&0o7777n/);
  assert.match(b.javascript,/result.primary!=='WORKER_DEADLINE'/);assert.match(b.javascript,/result.processGroupAbsent!==true/);
  const quoted=b.command.slice(b.command.indexOf(" -e '")+5,-6);assert.equal(quoted.replaceAll("'\\''","'"),b.javascript);
});
test('source drift, missing or surplus inputs deny before generating a command',()=>{
  for(const pin of P6_METADATA_SUPERVISOR_INPUTS){const s=input();s[pin.path]=Buffer.concat([s[pin.path],Buffer.from(' ')]);assert.throws(()=>buildP6ExistingNodeSupervisorQualification(s),/P6_QUAL_SOURCE/);}
  const s=input();s.extra=Buffer.from('x');assert.throws(()=>buildP6ExistingNodeSupervisorQualification(s),/P6_QUAL_SOURCE/);
});
