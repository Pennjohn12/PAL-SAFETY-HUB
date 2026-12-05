function New-RulesAffectedKeysRunLock {
  param(
    [string]$Path,
    [string]$ExpectedParent,
    [scriptblock]$CreateProvider = {
      param($LockPath)
      $token = [Guid]::NewGuid().ToString('N')
      try {
        $stream = [IO.File]::Open($LockPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
      } catch [IO.IOException] { throw 'RUN_LOCK_HELD' }
      catch { throw 'RUN_LOCK_ACQUIRE_FAILED' }
      try {
        $bytes = [Text.Encoding]::ASCII.GetBytes($token)
        $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true)
      } catch {
        try { $stream.Dispose() } catch {}
        throw 'RUN_LOCK_ACQUIRE_FAILED'
      }
      [pscustomobject]@{ Path=$LockPath; Token=$token; Stream=$stream }
    }
  )
  $resolvedPath = [IO.Path]::GetFullPath($Path)
  $resolvedParent = [IO.Path]::GetFullPath($ExpectedParent).TrimEnd('\')
  if ([IO.Path]::GetDirectoryName($resolvedPath) -ine $resolvedParent) { throw 'RUN_LOCK_ACQUIRE_FAILED' }
  try { $lock = & $CreateProvider $resolvedPath }
  catch {
    if ($_.Exception.Message -eq 'RUN_LOCK_HELD') { throw 'RUN_LOCK_HELD' }
    throw 'RUN_LOCK_ACQUIRE_FAILED'
  }
  if ($null -eq $lock -or $lock.Path -ine $resolvedPath -or $lock.Token -notmatch '^[0-9a-f]{32}$' -or $null -eq $lock.Stream) {
    throw 'RUN_LOCK_ACQUIRE_FAILED'
  }
  $lock
}

function Remove-OwnedRulesAffectedKeysRunLock {
  param(
    [object]$Lock,
    [string]$ExpectedParent,
    [string]$ExpectedOwnerSid,
    [scriptblock]$ReleaseProvider = {
      param($OwnedLock,$Parent,$OwnerSid)
      try { $OwnedLock.Stream.Dispose() } catch { throw 'RUN_LOCK_RELEASE_FAILED' }
      try {
        $item = Get-Item -LiteralPath $OwnedLock.Path -Force -ErrorAction Stop
        $owner = (Microsoft.PowerShell.Security\Get-Acl -LiteralPath $OwnedLock.Path -ErrorAction Stop).
          GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($item.PSIsContainer -or $null -ne $item.LinkType -or $item.FullName -ine $OwnedLock.Path -or
            $item.Directory.FullName -ine $Parent -or $item.Length -ne 32 -or $owner -ne $OwnerSid) {
          throw 'RUN_LOCK_NOT_OWNED'
        }
        if ([IO.File]::ReadAllText($OwnedLock.Path,[Text.Encoding]::ASCII) -cne $OwnedLock.Token) {
          throw 'RUN_LOCK_NOT_OWNED'
        }
        Remove-Item -LiteralPath $OwnedLock.Path -Force -ErrorAction Stop
        if (Test-Path -LiteralPath $OwnedLock.Path) { throw 'RUN_LOCK_RELEASE_FAILED' }
      } catch {
        if ($_.Exception.Message -eq 'RUN_LOCK_NOT_OWNED') { throw 'RUN_LOCK_NOT_OWNED' }
        throw 'RUN_LOCK_RELEASE_FAILED'
      }
      $true
    }
  )
  if ($null -eq $Lock -or $Lock.Path -notlike '*pal-rules-affected-keys-r01.lock' -or
      $Lock.Token -notmatch '^[0-9a-f]{32}$' -or $null -eq $Lock.Stream) { throw 'RUN_LOCK_NOT_OWNED' }
  try { $released = & $ReleaseProvider $Lock ([IO.Path]::GetFullPath($ExpectedParent).TrimEnd('\')) $ExpectedOwnerSid }
  catch {
    if ($_.Exception.Message -eq 'RUN_LOCK_NOT_OWNED') { throw 'RUN_LOCK_NOT_OWNED' }
    throw 'RUN_LOCK_RELEASE_FAILED'
  }
  if ($released -ne $true) { throw 'RUN_LOCK_RELEASE_FAILED' }
  $true
}
