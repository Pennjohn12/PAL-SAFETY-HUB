// Pure candidate/lock models. No changes to dependencies or registry/SDK access.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {historicalSdkRead} from './helpers/historical-sdk-dependency-inputs.mjs';
import {buildSdkAuditPatchCandidate,validateSdkPatchLock,SDK_PATCH_ROOT} from '../tools/package8-sdk-audit-patch-candidate.mjs';
test('saved audit yields only scoped patch overrides, unchanged top-level package and preserved unresolved baseline lock',()=>{
  const candidate=buildSdkAuditPatchCandidate(historicalSdkRead);
  assert.deepEqual(candidate.packageJson,fs.readFileSync('functions-employee-link/package.json'));
  assert.deepEqual(candidate.baselineLock,historicalSdkRead('functions-employee-link/pnpm-lock.yaml'));
  assert.match(candidate.state,/UNRESOLVED.*NOT_ADOPTABLE/);
  const text=candidate.workspaceYaml.toString();assert.match(text,/qs: 6\.16\.1/);assert.match(text,/fast-uri: 3\.1\.9/);
  assert.match(text,/'body-parser@>=2\.0\.0 <2\.4\.0': 2\.4\.0/);assert.match(text,/strictDepBuilds: true/);
  for(const text of ["'@firebase/util@1.15.3': false","'protobufjs@7.6.6': false",'uuid: 11.1.1',"'@grpc/grpc-js': 1.14.5",'proxy-addr: 2.0.8'])assert.ok(candidate.workspaceYaml.includes(text));
});

test('patch probe is isolated and approval-gated, with guarded resolution before frozen install and no SDK or adoption',()=>{
  const file='tools/package8-sdk-audit-patch-probe.ps1',source=fs.readFileSync(file,'utf8'),before=fs.existsSync(SDK_PATCH_ROOT);
  const hash=p=>createHash('sha256').update(fs.readFileSync(p)).digest('hex');
  const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
  assert.equal(hash(pwsh),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
  assert.ok(source.includes(hash('tools/package8-sdk-audit-patch-candidate.mjs')));
  assert.ok(source.includes(hash('tools/package8-isolated-sdk-restore-inputs.mjs')));
  assert.ok(source.includes(SDK_PATCH_ROOT.replaceAll('/','\\')));assert.ok(source.includes(buildSdkAuditPatchCandidate(historicalSdkRead).workspaceSha256));
  assert.equal((source.match(/'install','--lockfile-only','--no-frozen-lockfile'/g)||[]).length,1);
  assert.equal((source.match(/'install','--frozen-lockfile'/g)||[]).length,1);assert.equal((source.match(/'audit','--prod','--json'/g)||[]).length,1);
  assert.ok(source.indexOf("$stage='CANDIDATE_LOCK_PREFLIGHT'")<source.indexOf("$stage='ONE_FROZEN_REGISTRY_INSTALL'"));
  assert.ok(source.includes('CANDIDATE_INPUT_DRIFT'));assert.ok(source.includes('VULNERABLE_TARGET'));
  for(const token of ['--ignore-scripts','--verify-store-integrity','--strict-peer-dependencies','--fetch-retries=0','--pm-on-fail=error',
    "'node' 300000 2097152","'cli' 300000 2097152","'fixture-zero' 90000 2097152",'Require-Absent $root'])assert.ok(source.includes(token));
  assert.doesNotMatch(source,/--force|Remove-Item|gcloud|firebase deploy|--approved-reconciliation-sdk/);
  const parsed=spawnSync(pwsh,['-NoProfile','-Command',"$t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) '"+file+"'),[ref]$t,[ref]$e);if($e.Count){exit 1};'PARSER_PASS'"],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(parsed.status,0);assert.equal(parsed.stderr,'');assert.equal(parsed.stdout.trim(),'PARSER_PASS');
  const child=spawnSync(pwsh,['-NoProfile','-File',file],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(child.status,1);assert.equal(child.stderr,'');assert.equal(child.stdout.trim(),'P8_SDK_PATCH_PROBE_STOP|SPECIFIC_PATCH_PROBE_APPROVAL_REQUIRED');
  assert.equal(fs.existsSync(SDK_PATCH_ROOT),before);
});
test('altered source or advisory evidence cannot select arbitrary patch versions or weaken workspace policy',()=>{
  for(const name of ['functions-employee-link/package.json','functions-employee-link/pnpm-workspace.yaml','functions-employee-link/pnpm-lock.yaml',
    'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reconciliation-sdk-restore-r02/fixture-zero.stdout'])
    assert.throws(()=>buildSdkAuditPatchCandidate(file=>file===name?Buffer.from('PRIVATE changed input'):historicalSdkRead(file)),/^Error: SDK_PATCH_CANDIDATE_DENIED$/);
});
test('candidate lock source guard rejects unresolved vulnerable versions, alternate fetch origins or absent fixed targets',()=>{
  const sri=Buffer.alloc(64).toString('base64');
  const good="lockfileVersion: '9.0'\npackages:\n"+['body-parser@2.4.0','fast-uri@3.1.9','qs@6.16.1','firebase-admin@14.5.0','firebase-functions@7.4.0']
    .map(name=>"  "+name+":\n    resolution: {integrity: sha512-"+sri+"}\n").join('')+"\nsnapshots:\n";
  assert.equal(validateSdkPatchLock(good),true); // MODEL inventory, not real lock validation/install proof.
  for(const bad of [historicalSdkRead('functions-employee-link/pnpm-lock.yaml').toString(),good+'  qs@6.16.0:\n',
    good.replace('3.1.9','3.1.8'),good.replace('    resolution: {integrity: sha512-'+sri+'}\n',''),
    good.replace('  body-parser@2.4.0:',"  'body-parser@2.3.0':"),
    good+'  url: https://example.invalid/\n',good+'    resolution: {tarball: other}\n'])
    assert.throws(()=>validateSdkPatchLock(bad),/^Error: SDK_PATCH_CANDIDATE_DENIED$/);
});
