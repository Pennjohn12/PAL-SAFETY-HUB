// New r02 preparation only: no SDK/Java/process fixture execution or cleanup.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const runner='tools/package8-reconciliation-r02-run.ps1',prior='tools/package8-reconciliation-run.ps1';
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const hash=b=>createHash('sha256').update(b).digest('hex');
assert.equal(hash(fs.readFileSync(pwsh)),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
const parent='C:/Users/JVPAN/AppData/Local/Temp/';
const fresh=['pal-p8-reconciliation-runtime-r02','pal-p8-reconciliation-supervisor-r02','pal-rules-affected-keys-r01.lock'];
const evidence=['pal-p8-reconciliation-runtime-r01/emulator.stdout','pal-p8-reconciliation-runtime-r01/emulator.result.json',
  'pal-p8-reconciliation-supervisor-r01/emulator.stdout','pal-p8-reconciliation-supervisor-r01/emulator.result.json',
  'pal-p8-reconciliation-runtime-r02/emulator.stdout','pal-p8-reconciliation-runtime-r02/emulator.result.json',
  'pal-p8-reconciliation-supervisor-r02/emulator.stdout','pal-p8-reconciliation-supervisor-r02/emulator.result.json'];
const receiptHashes=evidence.map(p=>hash(fs.readFileSync(parent+p)));
assert.deepEqual(receiptHashes.slice(4),['4934ad51165f9263e56845c3d877ed17a47d47b1f1d11074face2705c19b4fb3',
  'c524b9484f5ec57a2db3c918b6b711e02f28ba2d1d9bb3874fba464a3227ecf2',
  '0ff86e34bb82cd01d53cd8b85836ff675929a5e67ba82764281824966c52ba44',
  'a2e97994bfca3a4196254207e893e6090ec59a2d66d5e8fdec39eeb56669360e']);
function unchanged(){
  for(const p of fresh.slice(0,2))assert.equal(fs.existsSync(parent+p),true,p); // consumed, preserve
  assert.equal(fs.existsSync(parent+fresh[2]),false);
  assert.deepEqual(evidence.map(p=>hash(fs.readFileSync(parent+p))),receiptHashes);
}
function invoke(args,timeout=10000){return spawnSync(pwsh,args,{encoding:'utf8',windowsHide:true,timeout,
  env:{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR}});}
test('fresh launcher differs ONLY in reviewed root/name/fixture pins and pinned pre-stop diagnostic insertion',()=>{
  const original=fs.readFileSync(prior,'utf8').replaceAll('\r\n','\n');
  assert.equal(hash(fs.readFileSync(prior)),'d65b5043fe5e27878949ab7e47d22c99ec7d3ba407a4f1b589823fb7c8df2104');
  const actual=fs.readFileSync(runner,'utf8').replaceAll('\r\n','\n');
  let expected=original.replaceAll('package8-reconciliation-run.ps1','package8-reconciliation-r02-run.ps1')
    .replaceAll('pal-p8-reconciliation-runtime-r01','pal-p8-reconciliation-runtime-r02')
    .replaceAll('pal-p8-reconciliation-supervisor-r01','pal-p8-reconciliation-supervisor-r02')
    .replace("9814 'f5e9b7bb8acc9f5e73d0337b9387a0dcdec534cb64798abd87ef58b04ab6bb0f'","10569 '364c3031f8c1a05e01f5373b31160d1bbfa90a6d26207b48bc767bbec8a6f591'")
    .replace("5249 '355d29e1f14d9b0923566480f16dd779a0b19d45c2e32cdfcbbecc2f9e8b3336'","6000 'c565fe677d1dd81a30e491cabc6f16d5a9db6c62b4549221c7cd7afee88276fa'");
  const insertion="  Import-ReviewedDefinitions (Join-Path $repo 'tools\\package8-reconciliation-process-diagnostic.ps1') 3021 '0f4b205b58db7e4ca1c629aacf886682d77be3f24098b9ff56a8485e5493394d' @('Get-ReconciliationDescendantObservation','Write-ReconciliationProcessObservation','Get-ReconciliationObservedProcessDefinition')\n"+
    "  # Same pinned bounded process body, with ONE fixed pre-stop observation.\n"+
    "  . ([scriptblock]::Create((Get-ReconciliationObservedProcessDefinition (Join-Path $repo 'tools\\package8-current-source-registry-validation.ps1'))))\n";
  expected=expected.replace("  $stage='PREFLIGHT';Require-ReconciliationSources;",insertion+"  $stage='PREFLIGHT';Require-ReconciliationSources;");
  assert.equal(actual,expected);
  assert.equal(hash(fs.readFileSync('tools/package8-reconciliation-process-diagnostic.ps1')),'0f4b205b58db7e4ca1c629aacf886682d77be3f24098b9ff56a8485e5493394d');
  unchanged();
});
test('fresh actual launcher parses and denies absent approval or unsupervised worker before workspace or SDK access',()=>{
  unchanged();const code="$t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) '"+runner+"'),[ref]$t,[ref]$e);if($e.Count){exit 1};'PARSER_PASS'";
  let r=invoke(['-NoProfile','-Command',code]);assert.equal(r.status,0);assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),'PARSER_PASS');
  for(const args of [[],['-ApprovedReconciliationRun','-Worker','-Executor','CONTROL_ROOM']]){
    r=invoke(['-NoProfile','-File',runner,...args]);assert.equal(r.status,1);assert.equal(r.stderr,'');
    assert.match(r.stdout,/^P8_RECONCILIATION_RUNTIME_STOP\|(SPECIFIC_APPROVAL_REQUIRED|SUPERVISOR_REQUIRED)\r?\n$/);
  }unchanged();
});
test('consumed metadata-only preflight refuses root reuse and preserves all receipts without SDK Java or root creation',()=>{
  unchanged();const r=invoke(['-NoProfile','-File',runner,'-PreparationSelfTest','-Executor','CONTROL_ROOM'],45000);
  assert.equal(r.status,1,'consumed preflight must refuse');assert.equal(r.stderr,'');
  assert.equal(r.stdout.trim(),'P8_RECONCILIATION_RUNTIME_FAIL|PREFLIGHT|EVIDENCE_PRESERVED');unchanged();
});
