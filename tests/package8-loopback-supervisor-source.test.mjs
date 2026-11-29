import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {buildLoopbackSupervisorSource} from '../tools/package8-loopback-supervisor-source.mjs';
test('derived observer source retains reviewed cap shutdown and disposal instead of another process framework',()=>{
  const a=buildLoopbackSupervisorSource(),s=a.source;
  assert.match(s,/function Invoke-LoopbackObservedBounded/);
  assert.equal((s.match(/& \$observeOwnedProcess \$process.Id \$process.StartTime.ToUniversalTime\(\).Ticks/g)||[]).length,2);
  for(const text of ['Stop-ExactTree $process.Id $tracked','Wait-CopyTasks $outCopy $errCopy','PROCESS_OUTPUT_CAP','PROCESS_TIMEOUT','PROCESS_DESCENDANT_REMAINS',
    '$info.EnvironmentVariables.Clear()','$info.CreateNoWindow=$true','if($process){$process.Dispose()}'])assert.ok(s.includes(text));
  assert.match(s,/\$timeoutMs -ne 75000 -or \$maximum -ne 65536/);
  assert.match(s,/LOOPBACK_OWNERSHIP_UNVERIFIED/);
  assert.equal(a.status,'SOURCE_ONLY_OBSERVER_CALLBACK_UNIMPLEMENTED_NO_EXECUTION_READINESS');
  assert.ok(!s.includes('Get-NetTCPConnection'));assert.ok(!s.includes('Get-CimInstance'));
});
test('pinned helper drift refuses before deriving executable definitions',()=>{
  const read=p=>fs.readFileSync(new URL('../'+p,import.meta.url));
  assert.throws(()=>buildLoopbackSupervisorSource({readRepo:p=>Buffer.concat([read(p),Buffer.from(' ')] )}),/LOOPBACK_SUPERVISOR_SOURCE_DENIED/);
});
