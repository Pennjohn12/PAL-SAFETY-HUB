$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-sdk14-process-diagnosis-r02'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$java='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\jdk-21.0.12.1-verified\jdk-21.0.12.1+1\bin\java.exe'
$project='demo-pal-package8-sdk14-transactions'
$currentSid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='IMPORT'
try {
  $helper=Join-Path $repo 'tools\package8-current-source-registry-validation.ps1'
  if((Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash.ToLowerInvariant() -cne '4f18e32fd1c0ac9c3f912c43aa6d1f4fdd5408afbc591bf15da7370a1771bb01'){throw 'HELPER_PIN'}
  $tokens=$null;$errors=$null
  $tree=[Management.Automation.Language.Parser]::ParseFile($helper,[ref]$tokens,[ref]$errors)
  if($errors.Count){throw 'HELPER_PARSE'}
  $type=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -ceq 'Add-Type'},$false))
  if($type.Count -ne 1){throw 'TYPE_DEFINITION'}
  Add-Type -TypeDefinition ($type[0].CommandElements[2].SafeGetValue())
  foreach($name in @('Hash-Of','Require-Absent','Get-OwnerSid','Require-OwnedFile','Quote-WindowsArgument','Resolve-Descendants','Update-TrackedDescendants','Stop-ExactTree','Wait-CopyTasks','Invoke-BoundedCapped','Set-ExactWorkspaceAcl','Require-ExactWorkspaceAcl','Initialize-SecureWorkspace')){
    $found=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false))
    if($found.Count -ne 1){throw 'HELPER_DEFINITION'}
    . ([scriptblock]::Create($found[0].Extent.Text))
  }
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  $launcher=Join-Path $repo 'tools\package8-sdk14-transaction-run.ps1'
  if((Get-FileHash -LiteralPath $launcher -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'c0245e8ed65ea16890fe4c07a6b078648dac69ed1b13a8b81f525b9374e831a0'){throw 'LAUNCHER_PIN'}
  $tree=[Management.Automation.Language.Parser]::ParseFile($launcher,[ref]$tokens,[ref]$errors)
  if($errors.Count){throw 'LAUNCHER_PARSE'}
  foreach($name in @('Get-Sdk14Environment','Get-Sdk14ProcessResult','Get-Sdk14ProcessFailure','Write-Sdk14ProcessReceipt','Invoke-Sdk14Process')){
    $found=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false))
    if($found.Count -ne 1){throw 'LAUNCHER_DEFINITION'}
    . ([scriptblock]::Create($found[0].Extent.Text))
  }
  $stage='FIXTURE_ROOT';Initialize-SecureWorkspace $root
  foreach($dir in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $dir)|Out-Null}
  $environment=Get-Sdk14Environment $root
  $stage='FIXTURE_PROCESS'
  $code="process.stdout.write('P8_FIXTURE_OK\n');process.stderr.write('P8_FIXTURE_ERR\n');"
  $result=Invoke-Sdk14Process $node @('--eval',$code) $root 'fixture-zero' 10000 1024 $environment
  if($result.ExitCode -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'fixture-zero.stdout')).Trim() -cne 'P8_FIXTURE_OK' -or
    [IO.File]::ReadAllText((Join-Path $root 'fixture-zero.stderr')).Trim() -cne 'P8_FIXTURE_ERR'){throw 'FIXTURE_RESULT'}
  $stage='EMPTY_NONZERO_FIXTURE'
  $result=Invoke-Sdk14Process $node @('--eval','process.exitCode=23') $root 'fixture-23' 10000 1024 $environment
  $receipt=Get-Content -LiteralPath (Join-Path $root 'fixture-23.result.json') -Raw|ConvertFrom-Json
  if($result.ExitCode -ne 23 -or $receipt.state -cne 'RETURNED' -or $receipt.exitCode -ne 23 -or
    $receipt.stdoutBytes -ne 0 -or $receipt.stderrBytes -ne 0){throw 'FIXTURE_RESULT'}
  Write-Output 'P8_PROCESS_WRAPPER_FIXTURES_PASS|FULL_ENVIRONMENT|EMPTY_EXIT23_CLASSIFIED|EVIDENCE_PRESERVED'
} catch {
  $kind=$_.Exception.GetType().Name
  if($kind -notin @('RuntimeException','MethodInvocationException','MethodException','ParameterBindingException','Win32Exception','InvalidOperationException','PropertyNotFoundException','ItemNotFoundException')){$kind='OTHER'}
  $category=$_.CategoryInfo.Category.ToString()
  if($category -notin @('NotSpecified','InvalidOperation','InvalidArgument','ObjectNotFound','NotImplemented','OperationStopped','WriteError','ResourceUnavailable','OpenError')){$category='OTHER'}
  $reason=if($_.Exception.Message -in @('PROCESS_START_FAILED','PROCESS_TIMEOUT','PROCESS_OUTPUT_CAP','PROCESS_DESCENDANT_REMAINS','PROCESS_TREE_TERMINATION_FAILED','STREAM_DRAIN_FAILED','FIXTURE_RESULT')){$_.Exception.Message}else{'UNCLASSIFIED'}
  Write-Output ('P8_PROCESS_FIXTURE_FAIL|'+$stage+'|'+$reason+'|'+$kind+'|'+$category+'|EVIDENCE_PRESERVED');exit 1
}
