[CmdletBinding()]
param([switch]$Run,[switch]$SelfTest)
$ErrorActionPreference='Stop'
$repo=Split-Path -Parent $PSScriptRoot
$shared=Join-Path $PSScriptRoot 'package9-factor-transaction-emulator-run.ps1'
$sharedSize=83736; $sharedHash='46df52e148b4bf424f5df50db59eb72d91fd6cac6cd60521f17d5472525eba4b'
function fail([string]$token){Write-Output "PACKAGE9_BROWSER_RESERVATION_RUNNER_FAIL=$token";exit 1}
if($Run -and $SelfTest){fail 'PROFILE_CONFLICT'}
try {
  $aclCommand=Get-Command -Name 'Microsoft.PowerShell.Security\Get-Acl' -CommandType Cmdlet -ErrorAction Stop
  if($aclCommand.Name -ne 'Get-Acl' -or $aclCommand.ModuleName -ne 'Microsoft.PowerShell.Security'){fail 'SECURITY_COMMAND'}
  $item=Get-Item -LiteralPath $shared -Force -ErrorAction Stop
  $owner=[System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  if($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -ne $shared -or $item.Length -ne $sharedSize -or (& $aclCommand -LiteralPath $shared).Owner -ne $owner){fail 'SHARED_RUNNER_PROVENANCE'}
  if((Get-FileHash -LiteralPath $shared -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sharedHash){fail 'SHARED_RUNNER_PROVENANCE'}
} catch { fail 'SHARED_RUNNER_PROVENANCE' }
if($SelfTest){& $shared -SelfTest -SmsBrowserReservation;exit $LASTEXITCODE}
if(-not $Run){Write-Output 'PACKAGE9_BROWSER_RESERVATION_RUNNER_APPROVAL_REQUIRED';exit 2}
& $shared -SmsBrowserReservation
exit $LASTEXITCODE
