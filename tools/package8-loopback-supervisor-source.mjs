// SOURCE GENERATION ONLY. Reuses the pinned bounded-process definition; does not
// evaluate PowerShell, import runtime networking, start a process or write files.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const HELPER='tools/package8-current-source-registry-validation.ps1';
const PIN='4f18e32fd1c0ac9c3f912c43aa6d1f4fdd5408afbc591bf15da7370a1771bb01';
const hash=b=>createHash('sha256').update(b).digest('hex');
const fail=()=>{throw Error('LOOPBACK_SUPERVISOR_SOURCE_DENIED');};
export function buildLoopbackSupervisorSource({readRepo=p=>fs.readFileSync(new URL('../'+p,import.meta.url))}={}){
  try{
    const bytes=readRepo(HELPER);if(bytes.length!==29130||hash(bytes)!==PIN)return fail();
    const raw=bytes.toString('utf8').replace(/\r\n/g,'\n');
    const begin=raw.indexOf('function Invoke-BoundedCapped('),end=raw.indexOf('\nfunction Set-ExactWorkspaceAcl(',begin);
    if(begin<0||end<begin)return fail();let source=raw.slice(begin,end);
    function replace(before,after){if(source.split(before).length!==2)return fail();source=source.replace(before,after);}
    replace('function Invoke-BoundedCapped(','function Invoke-LoopbackObservedBounded(');
    replace('[scriptblock]$sinkProbe=$null)', '[scriptblock]$sinkProbe=$null,[scriptblock]$observeOwnedProcess=$null)');
    replace('  Require-Absent $stdout;Require-Absent $stderr',
      "  if($null -eq $observeOwnedProcess -or $timeoutMs -ne 75000 -or $maximum -ne 65536){throw 'LOOPBACK_OBSERVER_REQUIRED'}\n  Require-Absent $stdout;Require-Absent $stderr");
    // Identity is passed directly from the owned process object, never inferred
    // from a matching process name. The observer itself remains unimplemented.
    const observe="$observation=@(& $observeOwnedProcess $process.Id $process.StartTime.ToUniversalTime().Ticks);if($observation.Count -ne 1 -or $observation[0] -isnot [bool] -or $observation[0] -cne $true){throw 'LOOPBACK_OWNERSHIP_UNVERIFIED'}";
    replace('    $timer=[System.Diagnostics.Stopwatch]::StartNew()',
      '    $timer=[System.Diagnostics.Stopwatch]::StartNew()\n    '+observe);
    replace('      Update-TrackedDescendants $tracked',
      '      Update-TrackedDescendants $tracked\n      '+observe);
    // Retain all original output caps, tracking, exact-tree termination, stream
    // drains and finally disposal byte-for-byte; no observer result is a pass.
    return Object.freeze({source,sha256:hash(source),helperSha256:PIN,
      status:'SOURCE_ONLY_OBSERVER_CALLBACK_UNIMPLEMENTED_NO_EXECUTION_READINESS'});
  }catch{return fail();}
}
