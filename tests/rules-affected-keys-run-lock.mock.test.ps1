$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\rules-affected-keys-run-lock.ps1')

$path = 'C:\Users\JVPAN\AppData\Local\Temp\pal-rules-affected-keys-r01.lock'
$parent = 'C:\Users\JVPAN\AppData\Local\Temp'
$held = $false; $released = 0
$creator = {
  param($p)
  if ($held) { throw 'RUN_LOCK_HELD' }
  $script:held = $true
  [pscustomobject]@{ Path=$p; Token=('a' * 32); Stream=[pscustomobject]@{} }
}
$releaser = {
  param($lock,$expectedParent,$sid)
  if (-not $held -or $lock.Token -ne ('a' * 32)) { throw 'RUN_LOCK_NOT_OWNED' }
  $script:held = $false; $script:released += 1; $true
}

$first = New-RulesAffectedKeysRunLock $path $parent $creator
try { $null = New-RulesAffectedKeysRunLock $path $parent $creator; throw 'SECOND_ACCEPTED' }
catch { if ($_.Exception.Message -ne 'RUN_LOCK_HELD') { throw } }

try { throw 'EARLY_EXCEPTION' }
catch { if ($_.Exception.Message -ne 'EARLY_EXCEPTION') { throw } }
finally { $null = Remove-OwnedRulesAffectedKeysRunLock $first $parent 'S-1-5-21-MOCK' $releaser }
if ($held -or $released -ne 1) { throw 'EARLY_RELEASE_FAILED' }

$second = New-RulesAffectedKeysRunLock $path $parent $creator
try {
  $null = Remove-OwnedRulesAffectedKeysRunLock $second $parent 'S-1-5-21-MOCK' { throw 'RUN_LOCK_RELEASE_FAILED' }
  throw 'RELEASE_FAILURE_ACCEPTED'
} catch { if ($_.Exception.Message -ne 'RUN_LOCK_RELEASE_FAILED') { throw } }
if (-not $held) { throw 'RELEASE_FAILURE_LOST_OWNERSHIP' }
$null = Remove-OwnedRulesAffectedKeysRunLock $second $parent 'S-1-5-21-MOCK' $releaser

$foreign = [pscustomobject]@{ Path=$path; Token=('b' * 32); Stream=[pscustomobject]@{} }
$foreignRemoved = $false
try {
  $null = Remove-OwnedRulesAffectedKeysRunLock $foreign $parent 'S-1-5-21-MOCK' {
    param($lock,$expectedParent,$sid)
    if ($lock.Token -ne ('a' * 32)) { throw 'RUN_LOCK_NOT_OWNED' }
    $script:foreignRemoved = $true; $true
  }
  throw 'FOREIGN_ACCEPTED'
} catch { if ($_.Exception.Message -ne 'RUN_LOCK_NOT_OWNED') { throw } }
if ($foreignRemoved) { throw 'FOREIGN_REMOVED' }

Write-Output 'RULES_AFFECTED_KEYS_RUN_LOCK_MOCK_PASS'
