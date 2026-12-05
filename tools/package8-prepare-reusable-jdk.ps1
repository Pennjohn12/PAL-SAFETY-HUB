param([switch]$ApprovedAcquisition, [string]$Executor='')

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if(-not $ApprovedAcquisition -or $Executor -cne 'CONTROL_ROOM') {
  Write-Output 'P8_JDK_SETUP_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
$stage='PROVENANCE';$lockHandle=$null
$root='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\jdk-21.0.12.1-verified'
$lockPath='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\jdk-21.0.12.1-verified.lock'
$helper='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB\tools\package9-factor-transaction-emulator-run.ps1'
$currentSid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
try {
  $aclCommand=Get-Command 'Microsoft.PowerShell.Security\Get-Acl' -CommandType Cmdlet -ErrorAction Stop
  $webRequestCommand=Get-Command 'Microsoft.PowerShell.Utility\Invoke-WebRequest' -CommandType Cmdlet -ErrorAction Stop
  $item=Get-Item -LiteralPath $helper -Force
  if($item.PSIsContainer -or $null -ne $item.LinkType -or $item.FullName -cne $helper -or
    (& $aclCommand -LiteralPath $helper).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $currentSid -or
    (Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash.ToLowerInvariant() -ne '5a6a5506d4321be01962f9dd8cfa3cfbc41cb0defa2f8629793f3d0ef62f53a8') { throw 'HELPER_PROVENANCE' }
  # Import only named, hash-pinned helper definitions; never execute the old runner.
  $tokens=$null;$errors=$null
  $tree=[Management.Automation.Language.Parser]::ParseFile($helper,[ref]$tokens,[ref]$errors)
  if($errors.Count){throw 'HELPER_PARSE'}
  $names=@('Hash-Of','Require-Absent','Get-OwnerSid','Get-TrustedAclModelReason','New-AclDiagnosticToken',
    'Require-TrustedAcl','Set-ExactWorkspaceAcl','Test-ExactWorkspaceAclModel','Require-ExactWorkspaceAcl',
    'Initialize-SecureWorkspace','Invoke-BoundedJdkDownload','Get-ValidatedJdkRoot','Read-ValidatedJdkRoot','Get-JdkArchiveHash')
  foreach($name in $names){
    $found=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false))
    if($found.Count -ne 1){throw 'HELPER_DEFINITION'}
    . ([scriptblock]::Create($found[0].Extent.Text))
  }
  $stage='PARENT'
  $parent='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools'
  $parentItem=Get-Item -LiteralPath $parent -Force
  if(-not $parentItem.PSIsContainer -or $null -ne $parentItem.LinkType -or $parentItem.FullName -cne $parent -or
    ($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'PARENT_PROVENANCE'}
  $stage='ABSENCE';Require-Absent $root;Require-Absent $lockPath
  $stage='LOCK'
  $lockHandle=[IO.File]::Open($lockPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
  $lockBytes=[Text.Encoding]::ASCII.GetBytes("CONTROL_ROOM_JDK_SETUP`n")
  $lockHandle.Write($lockBytes,0,$lockBytes.Length);$lockHandle.Flush($true)
  $stage='WORKSPACE';$created=$false
  Initialize-SecureWorkspace $root ([ref]$created)
  $zip=Join-Path $root 'microsoft-jdk-21.0.12.1.zip'
  $stage='DOWNLOAD'
  Invoke-BoundedJdkDownload 'https://aka.ms/download-jdk/microsoft-jdk-21.0.12.1-windows-x64.zip' $zip 180
  $stage='ARCHIVE'
  $zipItem=Get-Item -LiteralPath $zip -Force
  if($zipItem.PSIsContainer -or $null -ne $zipItem.LinkType -or $zipItem.FullName -cne $zip -or
    $zipItem.Length -ne 201096952 -or (Get-JdkArchiveHash $zip) -ne '192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f'){throw 'ARCHIVE_PROVENANCE'}
  $stage='MANIFEST';$evidence=Read-ValidatedJdkRoot $zip
  $stage='EXTRACTION';Expand-Archive -LiteralPath $zip -DestinationPath $root -ErrorAction Stop
  $jdkRoot=Join-Path $root $evidence.Root;$bin=Join-Path $jdkRoot 'bin';$java=Join-Path $bin 'java.exe'
  $stage='JAVA_PROVENANCE'
  foreach($dir in @($jdkRoot,$bin)){
    $dirItem=Get-Item -LiteralPath $dir -Force
    if(-not $dirItem.PSIsContainer -or $null -ne $dirItem.LinkType -or $dirItem.FullName -cne $dir -or
      ($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'JAVA_LAYOUT'}
  }
  $javaItem=Get-Item -LiteralPath $java -Force
  if($javaItem.PSIsContainer -or $null -ne $javaItem.LinkType -or $javaItem.FullName -cne $java -or
    ($javaItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
    $javaItem.Length -ne $evidence.JavaLength -or (Get-JdkArchiveHash $java) -ne $evidence.JavaHash){throw 'JAVA_BYTES'}
  $stage='ACL'
  Require-ExactWorkspaceAcl $root
  Require-TrustedAcl 'WORKSPACE' $root;Require-TrustedAcl 'JDK_ROOT' $jdkRoot
  Require-TrustedAcl 'BIN' $bin;Require-TrustedAcl 'JAVA' $java
  $stage='RECEIPT'
  $receipt=[ordered]@{format='pal-reusable-jdk-v1';archiveBytes=201096952;
    archiveSha256='192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f';
    root=$evidence.Root;javaBytes=$evidence.JavaLength;javaSha256=$evidence.JavaHash;
    javaExecuted=$false;source='https://aka.ms/download-jdk/microsoft-jdk-21.0.12.1-windows-x64.zip'}
  $serialized=($receipt|ConvertTo-Json -Depth 4)+"`n"
  $receiptPath=Join-Path $root 'receipt.json'
  $stream=[IO.File]::Open($receiptPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try{$bytes=[Text.Encoding]::UTF8.GetBytes($serialized);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
  if([IO.File]::ReadAllText($receiptPath) -cne $serialized){throw 'RECEIPT_READBACK'}
  Write-Output 'P8_REUSABLE_JDK_SETUP_PASS|JAVA_NOT_EXECUTED|EVIDENCE_PRESERVED'
} catch {
  # Stage is fixed locally; never disclose exception/path/ACL/archive member content.
  Write-Output ('P8_REUSABLE_JDK_SETUP_FAIL|'+$stage+'|EVIDENCE_PRESERVED');exit 1
} finally {
  if($null -ne $lockHandle){$lockHandle.Dispose()}
}
