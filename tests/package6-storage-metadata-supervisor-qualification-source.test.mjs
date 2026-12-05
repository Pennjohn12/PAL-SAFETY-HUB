import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildP6MetadataSupervisorQualification,P6_METADATA_SUPERVISOR_INPUTS} from '../tools/package6-storage-metadata-supervisor-qualification-source.mjs';
const sources=()=>Object.fromEntries(P6_METADATA_SUPERVISOR_INPUTS.map(pin=>[pin.path,fs.readFileSync(new URL('../'+pin.path,import.meta.url))]));
const digest=b=>createHash('sha256').update(b).digest('hex');
test('source-only qualification pins exact current inputs and maps only reviewed collector import',()=>{
  const built=buildP6MetadataSupervisorQualification(sources());new vm.Script(built.javascript); // PARSE ONLY, never execute
  assert.equal(built.files.length,5);assert.equal(built.credentialOperations,0);assert.equal(built.metadataOperations,0);assert.equal(built.executionReady,false);
  assert.equal(built.root,'/home/jvpanettiere/pal-p6-storage-target-metadata-r01');
  assert.equal(built.commandSha256,digest(Buffer.from(built.command)));assert.ok(Buffer.byteLength(built.command)<=65536);
  assert.ok(built.command.startsWith('(if [ -z "${BASH_VERSION-}" ]'));assert.ok(built.command.includes('else exec -c /usr/local/nvm/versions/node/v26.13.0/bin/node --input-type=module -e '));
  const quoted=built.command.slice(built.command.indexOf(" -e '")+5,-6);
  assert.equal(quoted.replaceAll("'\\''","'"),built.javascript);
  const match=built.javascript.match(/const files=(\[.*\]);\n/);assert.ok(match);const files=JSON.parse(match[1]);
  for(const file of files){const bytes=Buffer.from(file.base64,'base64');assert.equal(digest(bytes),file.sha256);assert.equal(bytes.length,file.bytes);}
  const contract=Buffer.from(files.find(f=>f.path.endsWith('/worker-contract.mjs')).base64,'base64').toString();
  assert.match(contract,/from '.\/collector.mjs'/);assert.doesNotMatch(contract,/from '.\/package6-storage-target-metadata.mjs'/);
  const worker=Buffer.from(files.find(f=>f.path.endsWith('/worker.mjs')).base64,'base64').toString();
  assert.match(worker,/setInterval/);assert.doesNotMatch(worker,/runP6StorageMetadataWorker\(|collectP6StorageTargetMetadata\(|spawn\(|sessionCommand\(/);
  assert.match(built.javascript,/result.primary!=='WORKER_DEADLINE'/);assert.match(built.javascript,/result.processGroupAbsent!==true/);
  assert.ok(built.javascript.includes("})+'\\n'));"));assert.ok(!built.javascript.includes("})+'\\\\n'));"));
  assert.match(built.javascript,/PRIMARY=.*safe\(result\?\.primary\)/);
});
test('changed missing extra accessor and forged source buffers refuse before any generated execution',()=>{
  for(const pin of P6_METADATA_SUPERVISOR_INPUTS){const input=sources();input[pin.path]=Buffer.concat([input[pin.path],Buffer.from(' ')]);assert.throws(()=>buildP6MetadataSupervisorQualification(input),/P6_QUAL_SOURCE/);}
  const missing=sources();delete missing[P6_METADATA_SUPERVISOR_INPUTS[0].path];assert.throws(()=>buildP6MetadataSupervisorQualification(missing));
  const extra=sources();extra.unknown=Buffer.from('x');assert.throws(()=>buildP6MetadataSupervisorQualification(extra));
  const accessor=sources();let called=false;Object.defineProperty(accessor,P6_METADATA_SUPERVISOR_INPUTS[0].path,{get(){called=true;throw Error('PRIVATE');}});
  assert.throws(()=>buildP6MetadataSupervisorQualification(accessor),/P6_QUAL_SOURCE/);assert.equal(called,false);
});
