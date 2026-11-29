import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildP6StorageMetadataNativeWorkerSource as build,P6_METADATA_WORKER_FAILURE_STAGES as stages} from '../tools/package6-storage-metadata-native-worker-source.mjs';
test('native entry source parses UNEXECUTED with fixed approval/runtime/env guards before SDK binding',()=>{
  const out=build(),bytes=Buffer.from(out.base64,'base64'),text=bytes.toString('utf8');
  assert.equal(out.executionReady,false);assert.equal(out.name,'worker.mjs');assert.equal(bytes.length,out.bytes);assert.equal(createHash('sha256').update(bytes).digest('hex'),out.sha256);
  new vm.Script('(async()=>{\n'+text.replace(/^import [^\n]+;\n/gm,'')+'\n})');
  assert.ok(text.indexOf('process.argv.length!==3')<text.indexOf('await start()'));
  assert.ok(text.includes("keys.length!==3"));assert.ok(text.includes("guard();stage='SDK_'+name;return spawn(...args)"));assert.ok(text.includes("stage='OUTPUT';return fs.writeSync(1,bytes,0,bytes.length)"));
  assert.doesNotMatch(text,/console\.|\.message|process\.stderr|setTimeout|setInterval|print-access-token/);
  assert.ok(text.includes("catch{process.exitCode=stages[stage]??54;}"));
});
test('all fixed worker failure stages have distinct exit codes and never include provider text',()=>{
  assert.equal(new Set(Object.values(stages)).size,13);assert.ok(Object.values(stages).every(x=>Number.isInteger(x)&&x>=41&&x<=53));
  for(const key of ['SDK_ACCOUNT','SDK_PROJECT','SDK_TOKEN','HTTP_PROJECT','HTTP_BUCKETS','OUTPUT'])assert.ok(Object.hasOwn(stages,key));
});
