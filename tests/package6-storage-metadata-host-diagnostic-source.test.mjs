import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {buildP6StorageMetadataHostDiagnosticSource as build} from '../tools/package6-storage-metadata-host-diagnostic-source.mjs';
import {P6_METADATA_HOST_GRAPH as graph,P6_METADATA_HOST_BUILD_INPUTS as helpers} from '../tools/package6-storage-metadata-host-source.mjs';
import {P6_METADATA_SUPERVISOR_INPUTS as original} from '../tools/package6-storage-metadata-supervisor-qualification-source.mjs';
const inputs=()=>Object.fromEntries([...new Set([...graph,...helpers,...original].map(x=>x.path))].map(path=>[path,fs.readFileSync(new URL('../'+path,import.meta.url))]));
test('host-only diagnostic SOURCE retains exact guards and cannot reach credentials, APIs, root, worker or writes',()=>{
  const out=build(inputs());new vm.Script('(async()=>{'+out.javascript+'})');
  assert.ok(out.commandBytes<32768);assert.equal(out.executionReady,false);
  assert.ok(out.javascript.includes("hostCheck='ENTRY_ENV'"));assert.ok(out.javascript.includes("hostCheck='TOOL_'+code.value"));
  assert.doesNotMatch(out.javascript,/print-access-token|auth list|fetch\(|spawn\(|mkdirSync\(|openSync\(|writeSync\(|ATTEMPT_CONSUMED|RUN_STARTED|superviseP6MetadataWorker/);
  assert.equal((out.javascript.match(/await import\(/g)||[]).length,2);
  assert.ok(out.javascript.includes('credentialOperations:0,metadataGets:0,remoteFilesCreated:0'));
  const source=inputs();source[graph[0].path]=Buffer.concat([source[graph[0].path],Buffer.from(' ')]);
  assert.throws(()=>build(source),/^Error: P6_METADATA_HOST_SOURCE_DRIFT$/);
});
