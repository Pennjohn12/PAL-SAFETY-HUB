import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {historicalSdkRead} from './helpers/historical-sdk-dependency-inputs.mjs';
const source=fs.readFileSync(new URL('../tools/package8-browser-sdk-isolated-probe.ps1',import.meta.url),'utf8');
test('probe has a closed approval/worker boundary, one-use roots, exclusive retained lock and whole-tree watchdog',()=>{
  assert.match(source,/if\(-not \$ApprovedIsolatedBrowserProbe -or \$Executor -cne 'CONTROL_ROOM'\)/);
  assert.match(source,/PAL_BROWSER_PROBE_SUPERVISOR_PID/);assert.match(source,/SUPERVISOR_REQUIRED/);
  assert.match(source,/pal-p8-browser-grpc-probe-r01/);assert.match(source,/pal-p8-browser-grpc-probe-supervisor-r01/);
  assert.match(source,/'cli' 480000 2097152 \$outerEnvironment/);
  assert.match(source,/FileMode\]::CreateNew/);assert.match(source,/FileShare\]::None/);
  assert.match(source,/finally\{if\(\$null -ne \$lockStream\)\{\$lockStream\.Dispose\(\)\}\}/);
  assert.doesNotMatch(source,/Remove-Item|rmdir|taskkill|Stop-Process|firebase deploy|gcloud|emulators:start|--force/);
});
test('resolution is bounded and verified before full-graph audit, which must pass before frozen script-disabled installation',()=>{
  const ordered=["$stage='RESOLVE'","$stage='VERIFY_LOCK'","$stage='FULL_GRAPH_AUDIT'","$stage='FROZEN_INSTALL'","$stage='VERIFY_INSTALLED'"];
  for(let i=1;i<ordered.length;i++)assert.ok(source.indexOf(ordered[i-1])<source.indexOf(ordered[i]));
  for(const flag of ['--lockfile-only','--no-frozen-lockfile','--frozen-lockfile','--ignore-scripts','--ignore-pnpmfile',
    '--strict-peer-dependencies','--verify-store-integrity','--fetch-retries=0','--pm-on-fail=error'])assert.ok(source.includes(flag));
  assert.match(source,/'resolve'.*120000/);assert.match(source,/'audit'.*45000/);assert.match(source,/'install'.*180000/);
  assert.match(source,/npm_config_userconfig/);assert.match(source,/empty-global\.npmrc/);
  assert.match(source,/NO_SDK_EXECUTION/);assert.doesNotMatch(source,/--verify-.*sdk|--test|Import-Package|SDK_IMPORT/);
});
test('consumed browser probe retains exact historical backend lock while unchanged executor inputs and helpers match current bytes',()=>{
  for(const file of ['tools/package8-browser-sdk-probe-inputs.py','tools/package8-browser-probe-audit.mjs',
    'tools/package8-browser-sdk-advisory-check.mjs','tools/package8-browser-sdk-inventory.mjs',
    'tools/package8-current-source-offline-validation.py','tools/package8-current-source-registry-validation.ps1',
    'tools/package8-sdk14-transaction-run.ps1','tests/security-emulator/pnpm-lock.yaml','functions-employee-link/pnpm-lock.yaml']){
    const body=file==='functions-employee-link/pnpm-lock.yaml'?historicalSdkRead(file):fs.readFileSync(new URL('../'+file,import.meta.url)),hash=createHash('sha256').update(body).digest('hex');
    assert.ok(source.includes(hash),file+' SHA');assert.ok(source.includes(String(body.length)),file+' size');
  }
  assert.ok(!source.includes(createHash('sha256').update(fs.readFileSync(new URL('../functions-employee-link/pnpm-lock.yaml',import.meta.url))).digest('hex')));
  assert.equal(createHash('sha256').update(fs.readFileSync(new URL('./security-emulator/pnpm-lock.yaml',import.meta.url))).digest('hex'),
    '5466946ebd60ee8966ae6b4c02ef6f053decd53a630eacba8454ed1283f1f8b0');
  assert.doesNotMatch(source,/Copy-Item|Set-Content|Move-Item|projects\.html|firestore.*\.rules/);
});
