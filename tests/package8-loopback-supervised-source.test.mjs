import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
const read=p=>fs.readFileSync(new URL('../'+p,import.meta.url));
const source=read('tools/package8-loopback-supervised-source.ps1').toString();
const hash=b=>createHash('sha256').update(b).digest('hex');
test('supervisor and OS observer parse as source only, never invoke or import runtime definitions',()=>{
  const program="$ErrorActionPreference='Stop';foreach($p in @('tools/package8-loopback-supervised-source.ps1','tools/package8-loopback-os-observer-source.ps1')){$t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) $p),[ref]$t,[ref]$e);if($e.Count){throw 'SOURCE_PARSE'}};Write-Output 'SOURCE_AST_ONLY_PASS'";
  const out=execFileSync('C:\\Users\\JVPAN\\.cache\\codex-runtimes\\codex-primary-runtime\\dependencies\\native\\powershell\\pwsh.exe',
    ['-NoProfile','-Command',program],{encoding:'utf8',timeout:10000,maxBuffer:8192});
  assert.equal(out.trim(),'SOURCE_AST_ONLY_PASS');
});
test('all manifest files and explicit helper marker and executable provenance are current exact bytes',()=>{
  const bytes=read('PAL_CONTROL/PACKAGE_8_LOOPBACK_RUNTIME_SOURCE_MANIFEST.json'),manifest=JSON.parse(bytes);
  assert.ok(source.includes("Require-OwnedFile $manifestPath "+bytes.length+" '"+hash(bytes)+"'"));
  for(const pin of manifest.files){const b=read(pin.file);assert.equal(b.length,pin.bytes,pin.file);assert.equal(hash(b),pin.sha256,pin.file);}
  const marker=Buffer.from('ONE_LOOPBACK_ATTEMPT_NO_RETRY\n');assert.ok(source.includes("'ATTEMPT_STARTED') "+marker.length+" '"+hash(marker)+"'"));
  for(const [p,size,sha] of [['C:\\Users\\JVPAN\\AppData\\Local\\PAL-Security-Tools\\node-v22.23.2\\node-v22.23.2-win-x64\\node.exe',86997320,'0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'],
    ['C:\\Users\\JVPAN\\.cache\\codex-runtimes\\codex-primary-runtime\\dependencies\\native\\powershell\\pwsh.exe',301368,'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139']]){
    const b=fs.readFileSync(p);assert.equal(b.length,size);assert.equal(hash(b),sha);}
});
test('existing owned-service and bounded-worker lifecycles gate readiness and independent shutdown without a browser launcher',()=>{
  for(const text of ['Start-OwnedLocalService','Stop-OwnedLocalService','Invoke-BoundedCapped','75000 65536','Require-Absent $root',
    "Write-PalFixedCreateNew 'ATTEMPT_STARTED'","$stream.Flush($true)",'Read-PalLoopbackRunningSnapshot','Read-PalLoopbackStoppedSnapshot',
    "$decision -ceq 'BOUND'","Write-PalFixedCreateNew 'SUPERVISOR_READY'",'P8_LOOPBACK_SUPERVISOR_SERVER_ONLY_PASS|BROWSER_UNVERIFIED'])assert.ok(source.includes(text));
  assert.ok(source.indexOf("Write-PalFixedCreateNew 'ATTEMPT_STARTED'")<source.indexOf('$r=Invoke-BoundedCapped'));
  assert.ok(source.indexOf('Read-PalLoopbackStoppedSnapshot')<source.indexOf("Write-PalFixedCreateNew 'independent-server-receipt.json'"));
  assert.ok(!/Remove-Item|Set-ExecutionPolicy|Start-Process|Invoke-WebRequest|https:\/\/|firebase|gcloud|Enable.*CDP/.test(source));
});
