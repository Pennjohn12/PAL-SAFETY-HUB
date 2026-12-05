import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {prepareP6StorageMetadataHostSources as prepare,P6_METADATA_HOST_GRAPH as graph,P6_METADATA_HOST_BUILD_INPUTS as buildInputs} from '../tools/package6-storage-metadata-host-source.mjs';
import {P6_METADATA_SUPERVISOR_INPUTS as previous} from '../tools/package6-storage-metadata-supervisor-qualification-source.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const inputs=()=>Object.fromEntries([...new Set([...graph,...previous,...buildInputs].map(x=>x.path))].map(path=>[path,fs.readFileSync(new URL('../'+path,import.meta.url))]));
test('exact nine-file repository graph and two generated admission/worker sources prepare eleven guards without a runnable parent',()=>{
  const source=inputs(),out=prepare(source);assert.equal(out.files.length,11);assert.equal(out.requiredWorkerPins.length,11);
  assert.equal(out.executionReady,false);assert.equal(out.rootObservedAbsent,false);assert.equal(out.missing.length,2);assert.equal('command'in out,false);
  for(const [i,file]of out.files.slice(0,9).entries()){
    const bytes=Buffer.from(file.base64,'base64');assert.deepEqual(bytes,source[graph[i].path]);assert.equal(hash(bytes),file.sha256);assert.equal(bytes.length,file.bytes);
  }
  assert.equal(out.requiredWorkerPins[0],out.root+'/worker.mjs');assert.ok(out.files.some(x=>x.path===out.requiredWorkerPins[0]));
  assert.deepEqual(out.buildInputs,buildInputs);assert.equal(buildInputs.length,6);
});
test('adapted native ports are parsed only, preserve group ownership policy and refuse old runtime/root/three-file manifest',()=>{
  const out=prepare(inputs()),bytes=Buffer.from(out.nativePorts.base64,'base64'),text=bytes.toString('utf8');
  assert.equal(bytes.length,out.nativePorts.bytes);assert.equal(hash(bytes),out.nativePorts.sha256);
  assert.ok(text.includes('manifest.files.length!==11'));assert.ok(text.includes('const expected='+JSON.stringify(out.requiredWorkerPins)+';'));
  assert.ok(text.includes("[WORKER,'--approved-p6-storage-target-metadata']"));
  assert.ok(text.includes('snapshot(P6_METADATA_LINUX_NODE,uid);'));assert.ok(text.includes('a.ctimeNs!==b.ctimeNs||a.uid!==b.uid||a.mode!==b.mode'));
  assert.ok(text.includes('stageExitCode=code;'));assert.ok(text.includes("stage:exitCode===0?'COMPLETE'"));assert.ok(text.includes('workerExitCode:'));
  assert.ok(text.includes('v22.23.2'));assert.ok(text.includes('identity.start'));assert.ok(text.includes('process.kill(-handle.pid,signal)'));
  assert.equal(text.includes('v26.13.0'),false);assert.equal(text.includes('metadata-node22-r01'),false);
  // Remove exact static import/export syntax for parse only; NEVER run Script.
  const unlinked=text.replace(/^import [^\n]+;\r?\n/gm,'').replace(/^export /gm,'');new vm.Script(unlinked);
});
test('missing/extra/changed/accessor source fails fixed before any candidate is returned',()=>{
  for(const kind of ['missing','extra','changed','accessor']){
    const source=inputs(),key=graph[7].path;let reads=0;
    if(kind==='missing')delete source[key];if(kind==='extra')source['tools/unknown.mjs']=Buffer.from('');
    if(kind==='changed')source[key]=Buffer.concat([source[key],Buffer.from(' ')]);
    if(kind==='accessor')Object.defineProperty(source,key,{get(){reads++;throw Error('PRIVATE');}});
    assert.throws(()=>prepare(source),/^Error: P6_METADATA_HOST_SOURCE_DRIFT$/);assert.equal(reads,0);
  }
  for(const pin of buildInputs){const source=inputs();source[pin.path]=Buffer.concat([source[pin.path],Buffer.from(' ')]);assert.throws(()=>prepare(source),/^Error: P6_METADATA_HOST_SOURCE_DRIFT$/);}
});
