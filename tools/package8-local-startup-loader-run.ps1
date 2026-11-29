param([switch]$ApprovedOnce,[switch]$GuardSelfTest)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if(@($ApprovedOnce,$GuardSelfTest).Where({$_}).Count -ne 1){throw 'EXACT_MODE_REQUIRED'}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$helpers=Join-Path $repo 'tools\package8-current-source-registry-validation.ps1'
if((Get-FileHash -LiteralPath $helpers).Hash.ToLowerInvariant() -cne '4f18e32fd1c0ac9c3f912c43aa6d1f4fdd5408afbc591bf15da7370a1771bb01'){throw 'HELPER_PIN'}
$prefix=[IO.File]::ReadAllText($helpers).Split([string[]]@('$minimalEnvironment=@'),[StringSplitOptions]::None)
if($prefix.Count -ne 2){throw 'HELPER_BOUNDARY'}
. ([scriptblock]::Create($prefix[0]))
$workspace='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-local-startup-loader-42ee087'
if($GuardSelfTest){$workspace+='-selftest'}
$candidate='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-script-policy-3139c79-r03\candidate'
$diagnostic=Join-Path $repo 'tools\package8-local-startup-loader.cjs'
$archive=Join-Path $repo 'output\package8-script-policy-3139c79\source.zip'
$stage='PROVENANCE';$claimed=$false;$passed=$false
try{
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  if((Hash-Of $diagnostic) -cne 'cc27dca2097d0f927363a203a58059d14d4c075c080150fa817ce68c8ee59058'){throw 'DIAGNOSTIC_PIN'}
  Require-OwnedFile $archive 154004 'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6'
  Require-ExactWorkspaceAcl (Split-Path $candidate -Parent)
  # Compare every source ZIP member byte-for-byte, without extracting or changing prior evidence.
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip=[IO.Compression.ZipFile]::OpenRead($archive)
  try{
    $expected=@('.env.pal-safety-hub-staging','activation-mode.js','callable-error.js','different-approver-provider.js',
      'employee-link-policy.js','employee-link-production-binding.js','employee-link-service.js','employee-link-transaction-adapter.js',
      'endpoint-handlers.js','firebase-admin-compat.js','guarded-dispatch.js','index.js','package.json','pnpm-lock.yaml',
      'pnpm-workspace.yaml','privileged-auth-policy.js','two-person-approval-policy.js')
    if($zip.Entries.Count -ne 17 -or (($zip.Entries.FullName|Sort-Object)-join '|') -cne (($expected|Sort-Object)-join '|')){throw 'ZIP_MANIFEST'}
    foreach($entry in $zip.Entries){
      $stream=$entry.Open();$algorithm=[Security.Cryptography.SHA256]::Create()
      try{$digest=([BitConverter]::ToString($algorithm.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}
      finally{$stream.Dispose();$algorithm.Dispose()}
      foreach($base in @($candidate,(Join-Path $repo 'functions-employee-link'))){
        Require-OwnedFile (Join-Path $base $entry.FullName) $entry.Length $digest
      }
    }
  }finally{$zip.Dispose()}
  $stage='WORKSPACE';Initialize-SecureWorkspace $workspace
  $claim=[IO.File]::Open((Join-Path $workspace 'attempt.claim'),'CreateNew','Write','None')
  try{$claim.WriteByte(1);$claim.Flush($true)}finally{$claim.Dispose()};$claimed=$true
  $state=Initialize-IsolatedState $workspace
  $fixed=Get-IsolatedEnvironment $state
  $fixed['GCLOUD_PROJECT']='demo-pal-p8-local-startup'
  $fixed['GOOGLE_CLOUD_PROJECT']='demo-pal-p8-local-startup'
  $fixed['FIREBASE_CONFIG']='{"projectId":"demo-pal-p8-local-startup"}'
  $fixed['PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT']='pal-demo@demo-pal-p8-local-startup.iam.gserviceaccount.com'
  $fixed['PAL_EMPLOYEE_LINK_ACTIVATION_MODE']='disabled'
  $fixed['GOOGLE_APPLICATION_CREDENTIALS']=Join-Path (Join-Path $state 'home') 'absent-credentials.json'
  $fixed['FUNCTION_TARGET']='revokeEmployeeLinkV1'
  $fixed['FUNCTION_SIGNATURE_TYPE']='http'
  $fixed['npm_config_registry']='https://example.invalid/'
  $mode=if($GuardSelfTest){'--guard-selftest'}else{'--approved-once'}
  $stage=if($GuardSelfTest){'GUARD_SELFTEST'}else{'LOADER_ONCE'}
  $result=Invoke-BoundedCapped $node @($diagnostic,$mode) $workspace (Join-Path $workspace 'loader.stdout') (Join-Path $workspace 'loader.stderr') 20000 2048 $fixed
  $text=[IO.File]::ReadAllText((Join-Path $workspace 'loader.stdout')).Trim()
  $expectedMarker=if($GuardSelfTest){'P8_LOCAL_STARTUP_GUARD_SELFTEST_PASS'}else{'P8_LOCAL_STARTUP_LOADER_PASS|TARGET=REVOKE|LOADER=1|HANDLER=0|IO=0'}
  if($text -cmatch '^P8_LOCAL_STARTUP_LOADER_STOP\|(ENVIRONMENT|PROVENANCE|GUARDS|LOADER)\|(IO_DENIED|MODULE_LOAD|SYNTAX|UNCLASSIFIED)$'){
    Write-Output $text
  }
  if($result.ExitCode -ne 0 -or $result.StderrLength -ne 0 -or $text -cne $expectedMarker){throw 'LOADER_NOT_PASSED'}
  Require-ExactWorkspaceAcl $workspace
  $passed=$true;Write-Output $expectedMarker
}catch{
  Write-Output ('P8_LOCAL_STARTUP_RUN_STOP|'+$stage)
}finally{
  if($claimed){
    $receipt=[ordered]@{passed=$passed;stage=$stage;guardSelfTest=[bool]$GuardSelfTest;loaderInvocations=([int](-not $GuardSelfTest -and $stage -eq 'LOADER_ONCE'));
      cloudRequests=0;handlerInvocations=0;listenerRequested=$false;deletion=$false;retry=$false;linuxImageVerified=$false;releaseReady=$false}
    $body=[Text.Encoding]::UTF8.GetBytes(($receipt|ConvertTo-Json -Compress))
    $file=[IO.File]::Open((Join-Path $workspace 'result.json'),'CreateNew','Write')
    try{$file.Write($body,0,$body.Length)}finally{$file.Dispose()}
    Write-Output 'P8_LOCAL_STARTUP_EVIDENCE_PRESERVED_NO_RETRY'
  }
}
if(-not $passed){exit 1}
