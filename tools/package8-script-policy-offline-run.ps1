param([switch]$ValidateLocal)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if(-not $ValidateLocal){throw 'LOCAL_VALIDATION_ARGUMENT_REQUIRED'}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$helpers=Join-Path $repo 'tools\package8-current-source-registry-validation.ps1'
if((Get-FileHash -LiteralPath $helpers).Hash.ToLowerInvariant() -cne '4f18e32fd1c0ac9c3f912c43aa6d1f4fdd5408afbc591bf15da7370a1771bb01'){throw 'HELPER_PIN'}
# Only reviewed declarations; exclude every historical self-test/install/audit main.
$prefix=[IO.File]::ReadAllText($helpers).Split([string[]]@('$minimalEnvironment=@'),[StringSplitOptions]::None)
if($prefix.Count -ne 2){throw 'HELPER_BOUNDARY'}
. ([scriptblock]::Create($prefix[0]))
$workspace='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-script-policy-3139c79-r03'
$prepare=Join-Path $repo 'tools\package8-script-policy-prepare.py'
$guard=Join-Path $repo 'tests\package8-script-policy-network-guard.cjs'
$stage='PROVENANCE';$claimed=$false;$passed=$false
try{
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  Require-OwnedFile $python 107312 'abc1aa0b5a63f745804e88789b2dfe6857582ec19ed36b3b5f9dc6b340212344'
  if((Hash-Of $prepare) -cne '77f1f6e109881c63bfff835783ed8c04d0a1aec35641bd626e7f83c613d250cd' -or
     (Hash-Of $guard) -cne 'e22b8086beddbaf3ac5bc3760679dfa2ccf664ee57f18636e6b9c98937180c30' -or
     (Hash-Of $runtimeCheck) -cne '733c0ffe2ed9272e066eaf6401f2ff69668054d82642a6ee7f6b674d87e16943'){throw 'LOCAL_PINS'}
  Initialize-SecureWorkspace $workspace
  $state=Initialize-IsolatedState $workspace;$casePrefix=''
  $claimed=$true
  $fixedEnvironment=Get-IsolatedEnvironment $state
  $fixedEnvironment.Remove('npm_config_ignore_scripts')
  $fixedEnvironment['npm_config_registry']='https://example.invalid/'
  $fixedEnvironment['npm_config_fetch_retries']='0'
  $fixedEnvironment['NODE_OPTIONS']='--require="'+$guard.Replace('\','/')+'"'
  $fixedEnvironment['GCLOUD_PROJECT']='demo-pal-p8-script-policy'
  $fixedEnvironment['FIREBASE_CONFIG']='{"projectId":"demo-pal-p8-script-policy"}'
  $fixedEnvironment['PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT']='pal-demo@demo-pal-p8-script-policy.iam.gserviceaccount.com'
  function Run-Case([string]$label,[string]$exe,[string[]]$argv,[string]$cwd,[int]$limit=60000){
    Invoke-BoundedCapped $exe $argv $cwd (Join-Path $workspace ($casePrefix+$label+'.stdout')) (Join-Path $workspace ($casePrefix+$label+'.stderr')) $limit 2097152 $fixedEnvironment
  }
  function Expect-Marker([string]$label,[object]$result,[string]$marker){
    if($result.ExitCode -ne 0 -or $result.StderrLength -ne 0 -or
       ([IO.File]::ReadAllText((Join-Path $workspace ($casePrefix+$label+'.stdout'))).Trim()) -cne $marker){throw 'CASE_FAILED'}
  }
  $stage='PREPARE'
  $result=Run-Case 'prepare' $python @('-B',$prepare,'--prepare') $workspace 300000
  Expect-Marker 'prepare' $result 'P8_SCRIPT_POLICY_PREPARE_PASS'
  $entry=Join-Path $workspace 'pnpm\bin\pnpm.mjs'
  $stage='TOOL_VERSIONS'
  $result=Run-Case 'node-version' $node @('--version') $workspace
  Expect-Marker 'node-version' $result 'v22.23.2'
  $result=Run-Case 'pnpm-version' $node @($entry,'--version') $workspace
  Expect-Marker 'pnpm-version' $result '11.19.0'
  $installArgs=@($entry,'install','--offline','--frozen-lockfile','--prod','--ignore-scripts=false','--config.strict-dep-builds=true','--config.side-effects-cache=false','--config.fetch-retries=0','--package-import-method=copy','--registry','https://example.invalid/','--store-dir',(Join-Path $state 'store'),'--cache-dir',(Join-Path $state 'cache'))
  $stage='DENY_POLICY_INSTALL'
  $candidate=Join-Path $workspace 'candidate'
  $result=Run-Case 'candidate-install' $node ($installArgs+@('--dir',$candidate)) $workspace 180000
  if($result.ExitCode -ne 0){throw 'CANDIDATE_INSTALL_FAILED'}
  foreach($name in @('package.json','pnpm-lock.yaml','pnpm-workspace.yaml')){
    if((Hash-Of (Join-Path $candidate $name)) -cne (Hash-Of (Join-Path (Join-Path $repo 'functions-employee-link') $name))){throw 'INSTALL_CHANGED_SOURCE'}
  }
  $stage='UNREVIEWED_SCRIPTS_DENIAL'
  $negative=Join-Path $workspace 'negative-unreviewed'
  $result=Run-Case 'negative-install' $node ($installArgs+@('--dir',$negative)) $workspace 180000
  $negativeText=[IO.File]::ReadAllText((Join-Path $workspace ($casePrefix+'negative-install.stdout')))+[IO.File]::ReadAllText((Join-Path $workspace ($casePrefix+'negative-install.stderr')))
  if($result.ExitCode -eq 0 -or -not $negativeText.Contains('ERR_PNPM_IGNORED_BUILDS') -or
     -not $negativeText.Contains('@firebase/util@1.15.3') -or -not $negativeText.Contains('protobufjs@7.6.6')){throw 'UNKNOWN_SCRIPT_NOT_DENIED'}
  $stage='SYNTAX_AND_DISABLED_GUARDS'
  $number=0
  foreach($file in Get-ChildItem -LiteralPath $candidate -Filter '*.js' -File){
    $number++;$result=Run-Case ('syntax-'+$number) $node @('--check',$file.FullName) $workspace
    if($result.ExitCode -ne 0 -or $result.StderrLength -ne 0){throw 'SYNTAX'}
  }
  if($number -ne 13){throw 'SOURCE_JS_COUNT'}
  Copy-Item -LiteralPath $runtimeCheck -Destination (Join-Path $candidate 'package8-current-source-runtime-check.js')
  $result=Run-Case 'runtime' $node @('package8-current-source-runtime-check.js') $candidate
  Expect-Marker 'runtime' $result 'P8_CURRENT_SOURCE_RUNTIME_CHECK_PASS'
  $stage='PRESERVATION'
  $result=Run-Case 'preservation' $python @('-B',$prepare,'--verify-preservation') $workspace 300000
  Expect-Marker 'preservation' $result 'P8_SCRIPT_POLICY_PRESERVATION_PASS'
  Require-ExactWorkspaceAcl $workspace
  $passed=$true
  Write-Output 'P8_SCRIPT_POLICY_OFFLINE_PASS|INSTALL=1|UNKNOWN_DENIAL=1|SYNTAX=13|GUARDS=7|PRESERVED=1'
  exit 0
}catch{
  Write-Output ('P8_SCRIPT_POLICY_OFFLINE_STOP|'+$stage)
  exit 1
}finally{
  if($claimed){
    $summary=[ordered]@{passed=$passed;stage=$stage;freshRegistryAudit=$false;cloudAction=$false;priorVerificationCacheReused=$true}
    $body=[Text.Encoding]::UTF8.GetBytes(($summary|ConvertTo-Json -Compress))
    $receipt=[IO.File]::Open((Join-Path $workspace 'local-result.json'),'CreateNew','Write')
    try{$receipt.Write($body,0,$body.Length)}finally{$receipt.Dispose()}
    Write-Output 'P8_SCRIPT_POLICY_EVIDENCE_PRESERVED_NO_RETRY'
  }
}
