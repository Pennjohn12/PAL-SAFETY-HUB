import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-ordinary-history-sdk-r01';
const runner='tools/package8-ordinary-history-sdk-run.ps1';
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const before=()=>fs.existsSync(root)?{mtime:fs.lstatSync(root).mtimeMs,size:fs.lstatSync(root).size}:null;
test('consumed historical runner retains its old checker pin and refuses unapproved invocation without touching evidence',()=>{
  assert.equal(createHash('sha256').update(fs.readFileSync(pwsh)).digest('hex'),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
  const source=fs.readFileSync(runner,'utf8');
  assert.match(source,/10000 1048576/);assert.match(source,/30000 65536/);assert.match(source,/Initialize-SecureWorkspace/);
  assert.match(source,/\[IO.FileShare\]::None/);assert.match(source,/PAL_EMPLOYEE_LINK_ACTIVATION_MODE'='disabled'/);
  assert.doesNotMatch(source,/Remove-Item|firebase deploy|gcloud|PAL_ORDINARY_HISTORY_CURSOR_KEY.*=/);
  assert.ok(source.indexOf('SPECIFIC_APPROVAL_REQUIRED')<source.indexOf('Initialize-SecureWorkspace'));
  for(const [variable,file] of [['entry','tools/package8-ordinary-history-sdk-check.mjs'],['builder','tools/package8-ordinary-history-source.py']]){
    const pin=source.match(new RegExp('Require-OwnedFile \\$'+variable+" (\\d+) '([a-f0-9]{64})'"));assert.ok(pin);
    const bytes=fs.readFileSync(file),current=createHash('sha256').update(bytes).digest('hex');
    if(variable==='entry'){
      assert.equal(Number(pin[1]),11923);assert.equal(pin[2],'e9943af5778ce2b51efe2faf3189afad56fa2322491daa70aa743574753387d3');
      assert.notEqual(current,pin[2],'Historical consumed approval must not silently authorize the changed shared qualifier');
    }else{assert.equal(bytes.length,Number(pin[1]));assert.equal(current,pin[2]);}
  }
  const manifest=fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_ORDINARY_HISTORY_SOURCE_MANIFEST.json');
  assert.ok(source.includes("19371 '"+createHash('sha256').update(manifest).digest('hex')+"'"));assert.equal(manifest.length,19371);
  const parse="$tokens=$null;$errors=$null;$null=[Management.Automation.Language.Parser]::ParseFile('"+process.cwd().replaceAll('\\','/')+'/'+runner+"',[ref]$tokens,[ref]$errors);if($errors.Count){exit 1};Write-Output 'PARSER_PASS'";
  const parsed=spawnSync(pwsh,['-NoProfile','-NonInteractive','-Command',parse],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(parsed.status,0);assert.equal(parsed.stdout.trim(),'PARSER_PASS');assert.equal(parsed.stderr,'');
  const snapshot=before(),r=spawnSync(pwsh,['-NoProfile','-NonInteractive','-File',runner],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(r.status,1);assert.equal(r.stdout.trim(),'P8_ORDINARY_HISTORY_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED');assert.equal(r.stderr,'');assert.deepEqual(before(),snapshot);
});
test('native checker unapproved CLI refuses at fixed guard with no SDK or workspace writes',()=>{
  const snapshot=before(),r=spawnSync(process.execPath,['tools/package8-ordinary-history-sdk-check.mjs'],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(r.status,1);assert.equal(r.stdout.trim(),'P8_ORDINARY_HISTORY_SDK_FAIL|GUARD');assert.equal(r.stderr,'');assert.deepEqual(before(),snapshot);
});
