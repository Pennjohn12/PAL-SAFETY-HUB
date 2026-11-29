// Preparation models/read-only tool provenance only. No manager/install/network/SDK.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {historicalSdkRead} from './helpers/historical-sdk-dependency-inputs.mjs';
import {buildSdkRestoreInputs,emitSdkRestoreInputs,validateSdkRestoreAudit,RESTORE_INPUT_PINS,SDK_RESTORE_ROOT} from '../tools/package8-isolated-sdk-restore-inputs.mjs';
const hash=p=>createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const node='C:/Users/JVPAN/AppData/Local/PAL-Security-Tools/node-v22.23.2/node-v22.23.2-win-x64/node.exe';
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const script='tools/package8-isolated-sdk-registry-restore.ps1';

test('isolated restore validates all891 official manager files and exact three dependency inputs before any modeled copy',()=>{
  const before=fs.existsSync(SDK_RESTORE_ROOT),plan=buildSdkRestoreInputs(historicalSdkRead);
  assert.equal(plan.managerFiles,891);assert.equal(plan.totalManagerBytes,36692471);assert.equal(Object.keys(plan.files).length,894);
  const written=new Map();emitSdkRestoreInputs(plan,(name,b)=>{assert.equal(written.has(name),false);written.set(name,b);});
  assert.equal(written.size,894);
  for(const name of ['package.json','pnpm-lock.yaml','pnpm-workspace.yaml'])assert.deepEqual(written.get('source/'+name),historicalSdkRead('functions-employee-link/'+name));
  assert.equal(JSON.parse(written.get('source/package.json')).dependencies['firebase-admin'],'14.5.0');
  assert.equal(fs.existsSync(SDK_RESTORE_ROOT),before);
});

test('changed source manager or provenance inputs fail fixed without any modeled restoration',()=>{
  for(const name of [...Object.keys(RESTORE_INPUT_PINS),'@manager/CHANGELOG.md']){
    assert.throws(()=>buildSdkRestoreInputs(file=>{
      if(file===name)return Buffer.from('PRIVATE wrong source');
      return historicalSdkRead(file);
    }),/^Error: SDK_RESTORE_INPUTS_DENIED$/);
  }
  assert.throws(()=>buildSdkRestoreInputs(()=>{throw Error('PRIVATE unavailable source');}),/^Error: SDK_RESTORE_INPUTS_DENIED$/);
});

test('production audit requires exact zero vulnerabilities and no advisories, never a warning-only success',()=>{
  const good={metadata:{vulnerabilities:{info:0,low:0,moderate:0,high:0,critical:0}},advisories:{}};
  assert.equal(validateSdkRestoreAudit(good),true);
  for(const bad of [null,{}, {...good,advisories:{one:{}}}, {...good,advisories:[]},
    {...good,metadata:{vulnerabilities:{...good.metadata.vulnerabilities,high:1}}},
    {...good,metadata:{vulnerabilities:{...good.metadata.vulnerabilities,low:'0'}}},
    {...good,metadata:{vulnerabilities:{...good.metadata.vulnerabilities,unknown:0}}}])
    assert.throws(()=>validateSdkRestoreAudit(bad),/^Error: SDK_RESTORE_INPUTS_DENIED$/);
});

test('registry restore is separately gated, bounded and frozen with no SDK execution or cleanup; native parser/refusal pass',()=>{
  assert.equal(hash(node),'0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4');
  assert.equal(hash(pwsh),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
  const source=fs.readFileSync(script,'utf8'),before=fs.existsSync(SDK_RESTORE_ROOT);
  assert.ok(source.includes(hash('tools/package8-isolated-sdk-restore-inputs.mjs')));
  assert.equal((source.match(/'install','--frozen-lockfile'/g)||[]).length,1);
  assert.equal((source.match(/'audit','--prod','--json'/g)||[]).length,1);
  for(const text of ['--ignore-scripts','--verify-store-integrity','--strict-peer-dependencies','--fetch-retries=0','--pm-on-fail=error',
    "'cli' 300000 2097152","'fixture-zero' 90000 2097152","'offline' 120000 2048",'Require-Absent $root',
    "'npm_config_userconfig'=(Join-Path $root 'empty.npmrc')",'Require-ExactWorkspaceAcl $historical'])assert.ok(source.includes(text),text);
  assert.doesNotMatch(source,/--force|--no-frozen|--no-verify|trustLockfile|minimum-release-age|Remove-Item|gcloud|firebase deploy|emulator|--approved-reconciliation-sdk/);
  const parsed=spawnSync(pwsh,['-NoProfile','-Command',"$t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) '"+script+"'),[ref]$t,[ref]$e);if($e.Count){exit 1};'PARSER_PASS'"],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(parsed.status,0);assert.equal(parsed.stderr,'');assert.equal(parsed.stdout.trim(),'PARSER_PASS');
  const refused=spawnSync(pwsh,['-NoProfile','-File',script],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(refused.status,1);assert.equal(refused.stderr,'');assert.equal(refused.stdout.trim(),'P8_SDK_RESTORE_STOP|SPECIFIC_REGISTRY_APPROVAL_REQUIRED');
  for(const mode of ['--prepare-approved','--verify-installed-and-audit']){
    const result=spawnSync(node,['tools/package8-isolated-sdk-restore-inputs.mjs',mode],{encoding:'utf8',timeout:10000,windowsHide:true,env:{SystemRoot:process.env.SystemRoot}});
    assert.equal(result.status,1);assert.equal(result.stderr,'');assert.equal(result.stdout.trim(),'P8_SDK_RESTORE_INPUTS_FAIL');
  }
  assert.equal(fs.existsSync(SDK_RESTORE_ROOT),before);
});

test('every restoration and patch-probe output label passes the actual pinned helper gate before receipt preflight; old labels reject',()=>{
  const helper='tools/package8-sdk14-transaction-run.ps1';
  assert.equal(hash(helper),'330dfc4267c5d517c483473205ac2219f22ae60598a0b173ad1097f7f4f9a908');
  const labels=['offline','node','cli','fixture-zero','fixture-23'];
  for(const target of [script,'tools/package8-sdk-audit-patch-probe.ps1']){
    const source=fs.readFileSync(target,'utf8'),actual=[...source.matchAll(/\$root '([^']+)' \d+ \d+ \$[A-Za-z]+/g)].map(m=>m[1]);
    assert.deepEqual(actual,labels);assert.equal(new Set(actual).size,actual.length);assert.equal((source.match(/\$r=Invoke-Sdk14Process/g)||[]).length,5);
  }
  const command="$t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) '"+helper+"'),[ref]$t,[ref]$e);if($e.Count){throw 'PARSE'};"+
    "$defs=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-Sdk14Process'},$false));if($defs.Count -ne 1){throw 'DEFINITION'};. ([scriptblock]::Create($defs[0].Extent.Text));"+
    "function Require-Absent([string]$p){throw 'SUPPORTED_LABEL_RECEIPT_PREFLIGHT'};"+
    "foreach($label in @('"+labels.join("','")+"')){try{$null=Invoke-Sdk14Process 'unused' @() 'unused' $label 1000 1024 @{};throw 'NO_STOP'}catch{if($_.Exception.Message -cne 'SUPPORTED_LABEL_RECEIPT_PREFLIGHT'){throw 'VALID_LABEL_REJECTED'}}};"+
    "foreach($label in @('prepare','version','install','audit','audit-check')){try{$null=Invoke-Sdk14Process 'unused' @() 'unused' $label 1000 1024 @{};throw 'NO_STOP'}catch{if($_.Exception.Message -cne 'PROCESS_LABEL_INVALID'){throw 'INVALID_LABEL_ACCEPTED'}}};'PROCESS_LABEL_CONTRACT_PASS'";
  const child=spawnSync(pwsh,['-NoProfile','-Command',command],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(child.status,0);assert.equal(child.stderr,'');assert.equal(child.stdout.trim(),'PROCESS_LABEL_CONTRACT_PASS');
});
