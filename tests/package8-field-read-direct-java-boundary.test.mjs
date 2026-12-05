import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const runner=fileURLToPath(new URL('../tools/package8-field-read-direct-java-run.ps1',import.meta.url));
const helper=fileURLToPath(new URL('../tools/package8-owned-local-service.ps1',import.meta.url));
const source=fs.readFileSync(runner,'utf8');
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const invoke=args=>spawnSync(pwsh,['-NoProfile','-File',runner,...args],{encoding:'utf8',timeout:30000,windowsHide:true});

test('direct-launch arguments match preserved official vendor Java contract and do not select any CLI',()=>{
  const vendor=fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-read-transactions-r02/home/.cache/firebase/tools/lib/node_modules/firebase-tools/lib/emulator/downloadableEmulators.js');
  assert.equal(vendor.length,16716);assert.equal(createHash('sha256').update(vendor).digest('hex'),'2fea3ea52235b3f3e9cd75e3c14c2e8a948a30cd98958ed2bd2d894823d45a6f');
  const command=`$t=$null;$e=$null;$tree=[Management.Automation.Language.Parser]::ParseFile('${runner.replaceAll("'","''")}',[ref]$t,[ref]$e);if($e.Count){exit 1};
    $f=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-DirectJavaArguments'},$false));
    if($f.Count -ne 1){exit 2};. ([scriptblock]::Create($f[0].Extent.Text));ConvertTo-Json -Compress -InputObject @(Get-DirectJavaArguments 'synthetic space/jar' 'synthetic space/rules')`;
  const child=spawnSync(pwsh,['-NoProfile','-Command',command],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(child.status,0,child.stdout+child.stderr);assert.equal(child.stderr,'');
  const args=JSON.parse(child.stdout).map(value=>value.replaceAll('\\','/'));
  assert.deepEqual(args,['-Dgoogle.cloud_firestore.debug_log_level=FINE','-Duser.language=en',
    '-Duser.home=synthetic space/home','-Djava.io.tmpdir=synthetic space/temp','-jar','synthetic space/jar',
    '--host','127.0.0.1','--port','8095','--webchannel_port','8285','--websocket_port','9150',
    '--rules','synthetic space/rules','--project_id','demo-pal-package8-field-read-transactions','--single_project_mode','true']);
  for(const flag of args.filter(value=>value.startsWith('--'))) assert.ok(vendor.toString().includes('"'+flag.slice(2)+'"'));
  assert.doesNotMatch(source,/firebase\.exe|emulators:exec|Invoke-WebRequest|Invoke-RestMethod|Get-ChildItem|Remove-Item|gcloud|pnpm|npm install/);
  assert.match(source,/Require-FieldReadSdk/);assert.match(source,/90000 2097152 \$environment/);
  assert.match(source,/New-RulesAffectedKeysRunLock/);assert.match(source,/exit 97/);
});

test('direct launcher rejects missing/combined approval modes before helpers or Java',()=>{
  for(const args of [[],['-ApprovedDemoRun'],['-ApprovedDemoRun','-ReadOnlyPreflight','-Executor','CONTROL_ROOM']]){
    const child=invoke(args);assert.equal(child.status,1);assert.equal(child.stderr,'');
    assert.equal(child.stdout.trim(),'P8_FIELD_DIRECT_STOP|SPECIFIC_APPROVAL_REQUIRED');
  }
});
test('direct worker refuses an unsupervised approval and outer watchdog metadata-only selftest passes',()=>{
  const denied=invoke(['-ApprovedDemoRun','-Executor','CONTROL_ROOM']);
  assert.equal(denied.status,1);assert.equal(denied.stderr,'');assert.equal(denied.stdout.trim(),'P8_FIELD_DIRECT_STOP|SUPERVISOR_REQUIRED');
  const outer=fileURLToPath(new URL('../tools/package8-field-read-direct-java-supervised-run.ps1',import.meta.url));
  const code=fs.readFileSync(outer,'utf8');
  assert.match(code,/180000/);assert.match(code,/2097152 \$environment/);
  assert.match(code,/Invoke-Sdk14Process \$hostFile/);assert.match(code,/PAL_P8_FIELD_SUPERVISOR_PID/);
  assert.doesNotMatch(code,/Remove-Item|firebase\.exe|emulators:exec/);
  const child=spawnSync(pwsh,['-NoProfile','-File',outer,'-SupervisorSelfTest','-Executor','CONTROL_ROOM'],
    {encoding:'utf8',timeout:45000,windowsHide:true});
  assert.equal(child.status,0,child.stdout+child.stderr);assert.equal(child.stderr,'');
  assert.equal(child.stdout.trim(),'P8_FIELD_SUPERVISOR_SELFTEST_PASS|EVIDENCE_PRESERVED');
});
test('direct failure classifier emits exact fixed reasons only, suppressing arbitrary sensitive text',()=>{
  const code=`$t=$null;$e=$null;$tree=[Management.Automation.Language.Parser]::ParseFile('${runner.replaceAll("'","''")}',[ref]$t,[ref]$e);if($e.Count){exit 1};
    $f=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-DirectJavaFailureReason'},$false));
    . ([scriptblock]::Create($f[0].Extent.Text));foreach($token in @('SERVICE_EARLY_EXIT','SERVICE_LISTENER_OWNER','SERVICE_TERMINATION_UNCERTAIN','MATRIX_EVIDENCE','PROCESS_TIMEOUT')){
      if((Get-DirectJavaFailureReason $token) -cne $token){exit 2}
    };foreach($bad in @('private token email path','SERVICE_EARLY_EXIT extra','service_early_exit',"SERVICE_EARLY_EXIT\n",'')){
      if((Get-DirectJavaFailureReason $bad) -cne 'UNKNOWN'){exit 3}
    };Write-Output 'DIRECT_FIXED_REASONS_PASS'`;
  const child=spawnSync(pwsh,['-NoProfile','-Command',code],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(child.status,0,child.stdout+child.stderr);assert.equal(child.stderr,'');
  assert.equal(child.stdout.trim(),'DIRECT_FIXED_REASONS_PASS');
});

test('listener readiness requires the owned child and exact loopback, rejecting races and unknown scope without network',()=>{
  const code=`. '${helper.replaceAll("'","''")}';
    function Update-TrackedDescendants($tracked){}
    $script:rows=@([pscustomobject]@{LocalPort=8095;OwningProcess=123;LocalAddress='127.0.0.1'});
    function Get-NetTCPConnection {param($State,$ErrorAction) $script:rows}
    $state=[pscustomobject]@{Process=[pscustomobject]@{HasExited=$false;Id=123};OutBound=[pscustomobject]@{Exceeded=$false};ErrBound=[pscustomobject]@{Exceeded=$false};Tracked=$null};
    Wait-OwnedLoopbackService $state 8095;
    foreach($row in @([pscustomobject]@{LocalPort=8095;OwningProcess=999;LocalAddress='127.0.0.1'},[pscustomobject]@{LocalPort=8095;OwningProcess=123;LocalAddress='0.0.0.0'})){
      $script:rows=@($row);$denied=$false;try{Wait-OwnedLoopbackService $state 8095}catch{if($_.Exception.Message -cne 'SERVICE_LISTENER_OWNER'){throw};$denied=$true};if(-not $denied){exit 1}
    };$denied=$false;try{Wait-OwnedLoopbackService $state 9999}catch{if($_.Exception.Message -cne 'SERVICE_SCOPE'){throw};$denied=$true};if(-not $denied){exit 2};
    $t=$null;$e=$null;$tree=[Management.Automation.Language.Parser]::ParseFile('${runner.replaceAll("'","''")}',[ref]$t,[ref]$e);
    foreach($name in @('Get-DirectJavaListenerReason','Require-OnlyOwnedJavaListeners','Require-DirectJavaStoppedListeners')){
      $f=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false));
      if($f.Count -ne 1){exit 4};. ([scriptblock]::Create($f[0].Extent.Text))
    };$ports=@(8095,4415,9150,8285);
    function New-Row([int]$port,[int]$owner=123,[string]$address='127.0.0.1'){[pscustomobject]@{LocalPort=$port;OwningProcess=$owner;LocalAddress=$address}}
    $base=@((New-Row 8095),(New-Row 9150),(New-Row 8285),(New-Row 50000));
    $script:rows=$base;Require-OnlyOwnedJavaListeners $state;
    if($state.InternalPort -ne 50000){exit 9};Require-OnlyOwnedJavaListeners $state;
    foreach($case in @(
      @{Row=(New-Row 12345);Reason='SERVICE_LISTENER_PORT'},
      @{Row=(New-Row 50001 123 '0.0.0.0');Reason='SERVICE_LISTENER_ADDRESS'},
      @{Row=(New-Row 50001 123 '::1');Reason='SERVICE_LISTENER_ADDRESS'},
      @{Row=[pscustomobject]@{LocalPort=4415;OwningProcess=999;LocalAddress='127.0.0.1'};Reason='SERVICE_LISTENER_PORT'},
      @{Row=(New-Row 4415);Reason='SERVICE_LISTENER_PORT'},
      @{Row=(New-Row 9150);Reason='SERVICE_LISTENER_PORT'},
      @{Row=(New-Row 9150 999);Reason='SERVICE_LISTENER_OWNER';Replace=1},
      @{Row=[pscustomobject]@{LocalPort='private token';OwningProcess=123;LocalAddress='private email'};Reason='SERVICE_LISTENER_MODEL'},
      @{Row=[pscustomobject]@{LocalPort=9150;LocalAddress='private path'};Reason='SERVICE_LISTENER_MODEL'})){
      $script:rows=if($case.ContainsKey('Replace')){@($base[0],$case.Row,$base[2],$base[3])}else{@($base)+@($case.Row)};
      $denied=$false;try{Require-OnlyOwnedJavaListeners $state}catch{if($_.Exception.Message -cne $case.Reason){throw};$denied=$true};if(-not $denied){exit 3}
    };
    if((Get-DirectJavaListenerReason @() 123) -cne 'SERVICE_LISTENER_PORT'){exit 5};
    if((Get-DirectJavaListenerReason @($null) 123) -cne 'SERVICE_LISTENER_MODEL'){exit 6};
    $script:rows=@($base)+@((New-Row 12345 999 '0.0.0.0'));Require-OnlyOwnedJavaListeners $state;
    $script:rows=@($base[0],$base[1],$base[2],(New-Row 50001));$denied=$false;
    try{Require-OnlyOwnedJavaListeners $state}catch{if($_.Exception.Message -cne 'SERVICE_INTERNAL_PORT_CHANGED'){throw};$denied=$true};if(-not $denied -or $state.InternalPort -ne 50000){exit 10};
    foreach($missing in 0..3){$subset=@(for($i=0;$i -lt 4;$i++){if($i -ne $missing){$base[$i]}});if((Get-DirectJavaListenerReason $subset 123) -cne 'SERVICE_LISTENER_PORT'){exit 11}};
    $script:rows=@();Require-DirectJavaStoppedListeners 123 50000;
    foreach($row in @((New-Row 50000 999),(New-Row 50001))){$script:rows=@($row);$denied=$false;
      try{Require-DirectJavaStoppedListeners 123 50000}catch{if($_.Exception.Message -cne 'SERVICE_TERMINATION_UNCERTAIN'){throw};$denied=$true};if(-not $denied){exit 12}}
    function Get-NetTCPConnection {param($State,$ErrorAction) throw 'private token email path'}
    $denied=$false;try{Require-OnlyOwnedJavaListeners $state}catch{if($_.Exception.Message -cne 'SERVICE_LISTENER_READ'){throw};$denied=$true};if(-not $denied){exit 7};
    foreach($reason in @('SERVICE_LISTENER_PORT','SERVICE_LISTENER_ADDRESS','SERVICE_LISTENER_MODEL','SERVICE_LISTENER_READ','SERVICE_INTERNAL_PORT_CHANGED')){
      $f=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-DirectJavaFailureReason'},$false));
      . ([scriptblock]::Create($f[0].Extent.Text));if((Get-DirectJavaFailureReason $reason) -cne $reason){exit 8}
    };Write-Output 'OWNED_LOOPBACK_MODEL_PASS'`;
  const child=spawnSync(pwsh,['-NoProfile','-Command',code],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(child.status,0,child.stdout+child.stderr);assert.equal(child.stderr,'');
  assert.equal(child.stdout.trim(),'OWNED_LOOPBACK_MODEL_PASS');
  const helpers=fs.readFileSync(helper,'utf8');
  assert.match(helpers,/Stop-ExactTree \$state\.Process\.Id \$state\.Tracked/);
  assert.match(helpers,/Wait-CopyTasks \$state\.OutCopy \$state\.ErrCopy/);
  assert.match(helpers,/SERVICE_TERMINATION_UNCERTAIN/);
  assert.ok(helpers.indexOf("$state.ErrFile=[IO.File]::Open")<helpers.indexOf('$state.Process.Start()'));
});

test('actual owned-service streams, exact termination and startup faults pass using only a synthetic Node child',()=>{
  const child=invoke(['-ServiceSelfTest','-Executor','CONTROL_ROOM']);
  assert.equal(child.status,0,child.stdout+child.stderr);assert.equal(child.stderr,'');
  assert.equal(child.stdout.trim(),'P8_FIELD_DIRECT_SERVICE_SELFTEST_PASS|EVIDENCE_PRESERVED');
});

test('direct metadata preflight passes without starting Java, Node SDK, CLI or emulator',()=>{
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-read-direct-java-r03';
  const before=fs.existsSync(root);assert.equal(before,false);
  const child=invoke(['-ReadOnlyPreflight','-Executor','CONTROL_ROOM']);
  assert.equal(child.status,0,child.stdout+child.stderr);assert.equal(child.stderr,'');
  assert.equal(child.stdout.trim(),'P8_FIELD_DIRECT_READONLY_PREFLIGHT_PASS');
  assert.equal(fs.existsSync(root),before);
});
