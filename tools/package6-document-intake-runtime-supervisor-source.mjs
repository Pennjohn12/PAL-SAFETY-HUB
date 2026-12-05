// Source generation only. Reuses the exact existing Windows Job, path, kernel
// identity and bounded-output implementation. Never compiles or runs PowerShell.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const PIN='8bd63379275a2ae4066d363581bbbf649e9f2e4bc6c00b0517f6dafb8ee1927c';
const denied=()=>{throw Error('P6_INTAKE_SUPERVISOR_SOURCE_DENIED');};
const hash=x=>createHash('sha256').update(x).digest('hex');
const replace=(source,from,to)=>{if(source.split(from).length!==2)denied();return source.replace(from,()=>to);};
const between=(source,start,end,text)=>{
  const a=source.indexOf(start),b=source.indexOf(end,a+start.length);
  if(a<0||b<0||source.indexOf(start,a+1)>=0)denied();return source.slice(0,a)+text+source.slice(b);
};
export function buildDocumentIntakeSupervisorSource(read=()=>fs.readFileSync(new URL('./package6-client-server-rules-local-run-r09.ps1',import.meta.url))){
  const bytes=read();if(!Buffer.isBuffer(bytes)||bytes.length!==37893||hash(bytes)!==PIN)denied();
  let source=bytes.toString('utf8').replaceAll('\r\n','\n');
  source=source.replaceAll('package6-client-server-rules-local-run-r09.ps1','package6-document-intake-runtime-local-run-r01.ps1')
    .replaceAll('package6-client-server-rules-local-host-r09.mjs','package6-document-intake-runtime-local-host.mjs')
    .replaceAll('package6-client-server-rules-local-host-source-r09.mjs','package6-document-intake-runtime-local-scope.mjs')
    .replaceAll('pal-p6-same-version-rules-r09','pal-p6-document-intake-runtime-r01')
    .replaceAll('MATRIX_NODE','CLIENT_NODE').replaceAll('matrix-complete.json','intake-complete.json')
    .replaceAll('MATRIX_COMPLETE_BEFORE_CLASSIFICATION','INTAKE_COMPLETE_BEFORE_CLASSIFICATION')
    .replaceAll('8097','8095').replaceAll('8098','8096').replaceAll('9151','9152').replaceAll('9201','8099');
  source=replace(source,"param([switch]$ApprovedPairedSyntheticRules,[switch]$ApprovedExactSyntheticCleanup,",
    "param([switch]$ApprovedSyntheticIntake,");
  source=replace(source,"if(-not $ApprovedPairedSyntheticRules -or -not $ApprovedExactSyntheticCleanup -or $Executor -cne 'CONTROL_ROOM' -or",
    "if(-not $ApprovedSyntheticIntake -or $Executor -cne 'CONTROL_ROOM' -or");
  source=source.replaceAll("'HOST_NODE','FIRESTORE_JAVA','STORAGE_JAVA','CLIENT_NODE','TEST_NODE'","'HOST_NODE','FIRESTORE_JAVA','CLIENT_NODE'");
  source=replace(source,"$ConsoleParents.Count -ge 5","$ConsoleParents.Count -ge 3");
  source=replace(source,"    elseif($image -ieq $Java -and $LaunchLabel -ceq 'storage-rules'){$role='STORAGE_JAVA'}\n",'');
  source=replace(source,"elseif($image -ieq $Node -and $LaunchLabel -ceq 'matrix'){$role='CLIENT_NODE'}",
    "elseif($image -ieq $Node -and $LaunchLabel -ceq 'client'){$role='CLIENT_NODE'}");
  source=replace(source,"  }elseif($Parent.Role -ceq 'CLIENT_NODE' -and $image -ieq $Node){$role='TEST_NODE'}","  }");
  source=replace(source,"          'storage-rules' {$argsExpected=@($binary,'-Duser.language=en','-jar',$Plan.storageJar,'serve')}\n",'');
  source=replace(source,"          'matrix' {$binary=$Plan.node;$argsExpected=@($binary,'--test','--test-concurrency=1',$Plan.matrix)}",
    "          'client' {$binary=$Plan.node;$argsExpected=@($binary,($Plan.root+'/candidate/client-main.mjs'))}");
  source=replace(source,"[int]$ExpectedInternalPort=0){","[int]$ExpectedInternalPort=0,[bool]$ExpectHttp=$true){");
  source=replace(source,"  $fixed=@(8095,8096,9152,8099);$owned=@($Listeners|Where-Object{$_.OwningProcess -in $OwnedIds})",
    "  $fixed=if($ExpectHttp){@(8095,8096,9152,8099)}else{@(8095,8096,9152)};$owned=@($Listeners|Where-Object{$_.OwningProcess -in $OwnedIds})");
  source=replace(source,"$internal.Count -ne 1 -or $owned.Count -ne 5","$internal.Count -ne 1 -or $owned.Count -ne ($fixed.Count+1)");
  // IsProcessInJob alone can describe a retained, already-exited handle. The
  // new source must recheck the same creation time and zero exit time before
  // releasing any child; the historical runner remains byte-identical.
  source=replace(source,
    " internal bool Validate(IntPtr job){bool member;return Handle!=null&&!Handle.IsInvalid&&IsProcessInJob(Handle,job,out member)&&member;}",
    " internal bool Validate(IntPtr job){bool member;long created,exited,kernel,user;return Handle!=null&&!Handle.IsInvalid&&IsProcessInJob(Handle,job,out member)&&member&&GetProcessTimes(Handle,out created,out exited,out kernel,out user)&&created==CreationFileTimeUtc&&exited==0;}");
  source=replace(source,"  foreach($row in $owned){", "  if(-not $ExpectHttp -and @($Listeners|Where-Object{$_.LocalPort -eq 8099}).Count){throw 'EARLY_HTTP_LISTENER'}\n  foreach($row in $owned){");
  source=replace(source,"  if(@($Listeners|Where-Object{$_.LocalPort -eq $internal[0].LocalPort}).Count -ne 1)",
    "  if($internal[0].OwningProcess -ne $firestoreId -or $internal[0].LocalPort -in @(8095,8096,9152,8099)){throw 'INTERNAL_LISTENER_ROLE'}\n  if(@($Listeners|Where-Object{$_.LocalPort -eq $internal[0].LocalPort}).Count -ne 1)");
  source=between(source,"  if($plan.executionAttempt -cne 'paired-synthetic-r09'", "  foreach($pin in $plan.files){",String.raw`  if($plan.executionAttempt -cne 'document-intake-r01' -or
    $plan.executionSupervisor -cne 'tools/package6-document-intake-runtime-local-run-r01.ps1' -or
    $plan.schemaVersion -ne 1 -or $plan.root -cne $root.Replace('\','/') -or
    $plan.node -cne $node.Replace('\','/') -or $plan.java -cne $java.Replace('\','/') -or
    $plan.project -cne 'pal-safety-hub-staging' -or $plan.backend -cne 'FRESH_LOCAL_FIRESTORE_ONLY' -or
    $plan.version -cne '0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7' -or
    $plan.hostMs -ne 210000 -or $plan.supervisorMs -ne 240000 -or
    $plan.ports.firestore -ne 8095 -or $plan.ports.webchannel -ne 8096 -or
    $plan.ports.websocket -ne 9152 -or $plan.ports.http -ne 8099 -or
    $plan.cleanup -cne 'NONE_RETAIN_ALL_EVIDENCE' -or
    $plan.fixture.records -ne 3 -or $plan.fixture.creates -ne 3 -or $plan.fixture.updates -ne 1 -or
    $plan.fixture.commits -ne 2 -or $plan.fixture.cases -ne 8 -or $plan.fixture.journalLines -ne 5 -or
    $plan.fixture.objects -ne 0 -or $plan.fixture.deletes -ne 0 -or
    $plan.files.Count -lt 20 -or $plan.files.Count -gt 20000){throw 'PLAN_SCOPE'}
  if($plan.consoleHelper.path -cne $console.Replace('\','/') -or $plan.consoleHelper.maxProcesses -ne 3 -or
    $plan.consoleHelper.maxPerRuntimeRole -ne 1 -or
    ($plan.consoleHelper.parentRoles -join ',') -cne 'HOST_NODE,FIRESTORE_JAVA,CLIENT_NODE' -or
    $plan.consoleHelper.creationWindowMs -ne 2000 -or $plan.consoleHelper.listenerAuthority -ne $false){throw 'CONSOLE_SCOPE'}
  if($plan.internalFirestoreListener.count -ne 1 -or $plan.internalFirestoreListener.host -cne '127.0.0.1' -or
    $plan.internalFirestoreListener.ownerRole -cne 'FIRESTORE_JAVA' -or
    $plan.internalFirestoreListener.portAssignment -cne 'OS_ASSIGNED_BY_GRPC_SERVER' -or
    $plan.internalFirestoreListener.nodeClientAccess -ne $false -or
    $plan.internalFirestoreListener.requireKernelIdentity -ne $true){throw 'INTERNAL_LISTENER_SCOPE'}
`);
  source=between(source,"    # Actual cache modules are rehashed", "  foreach($required in @(",String.raw`    Require-Pin $pin.path $pin.bytes $pin.sha256
  }
`);
  source=replace(source,"$listenersApproved=$false;$consoleIds=","$listenersApproved=$false;$clientApproved=$false;$consoleIds=");
  source=replace(source,"  Set-Acl -LiteralPath $root -AclObject $acl",String.raw`  Set-Acl -LiteralPath $root -AclObject $acl
  $observedAcl=Get-Acl -LiteralPath $root
  if(-not $observedAcl.AreAccessRulesProtected -or $observedAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $owner.Value){throw 'ROOT_OWNER_ACL'}
  $observedRules=@($observedAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
  $expectedSids=@($owner.Value,'S-1-5-18','S-1-5-32-544')
  if($observedRules.Count -ne 3){throw 'ROOT_ACL_COUNT'}
  foreach($rule in $observedRules){
    if($rule.IsInherited -or $rule.IdentityReference.Value -cnotin $expectedSids -or
      $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
      $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl -or
      $rule.InheritanceFlags -ne ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit) -or
      $rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None){throw 'ROOT_ACL_RULE'}
  }
  if(@($observedRules|ForEach-Object{$_.IdentityReference.Value}|Select-Object -Unique).Count -ne 3){throw 'ROOT_ACL_DUPLICATE'}`);
  source=between(source,"    GOOGLE_CLOUD_PROJECT=$plan.project;", "    METADATA_SERVER_DETECTION='none'",String.raw`    GOOGLE_CLOUD_PROJECT=$plan.project;GCLOUD_PROJECT=$plan.project;
    FIRESTORE_EMULATOR_HOST='127.0.0.1:8095';
    PAL_APPROVED_P6_DOCUMENT_INTAKE='CONTROL_ROOM_ONE_RUN';PAL_APPROVED_P6_UPLOAD_FLOW='CONTROL_ROOM_ONE_RUN';
`);
  source=replace(source,"$internalListener=Assert-P6OwnedListenerSet $listeners $ownedIds $process.Id $firestoreIdentity $java",
    "$internalListener=Assert-P6OwnedListenerSet $listeners $ownedIds $process.Id $firestoreIdentity $java 0 $false");
  source=replace(source,"@{fixedPorts=@(8095,8096,9152,8099);","@{fixedPorts=@(8095,8096,9152);");
  const gate=String.raw`    if($listenersApproved -and -not $clientApproved -and (Test-Path -LiteralPath (Join-Path $root 'client-waiting.json'))){
      $marker=Join-Path $root 'client-waiting.json'
      if((Get-Item -LiteralPath $marker).Length -gt 1024){throw 'CLIENT_MARKER_CAP'}
      $waiting=[IO.File]::ReadAllText($marker)|ConvertFrom-Json
      $clients=@($runtimeIdentities.Values|Where-Object{$_.Role -ceq 'CLIENT_NODE'})
      if($clients.Count -eq 0){Start-Sleep -Milliseconds 20;continue}
      if($clients.Count -ne 1 -or $waiting.hostPid -ne $process.Id -or
        $waiting.clientPid -ne $clients[0].Observation.ProcessId -or
        $waiting.planSha256 -cne $PlanSha256 -or -not $job.StillOwns($clients[0].Identity)){throw 'CLIENT_KERNEL_ASSOCIATION'}
      $ownedIds=@($job.Pids())
      if(@($ownedIds|Where-Object{-not $seen.Contains([int]$_)}).Count){Start-Sleep -Milliseconds 20;continue}
      if($clients[0].Observation.ProcessId -notin $ownedIds){throw 'CLIENT_NOT_LIVE_IN_JOB'}
      $listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)
      $ownedRows=@($listeners|Where-Object{$_.OwningProcess -in $ownedIds}|Select-Object LocalAddress,LocalPort,OwningProcess)
      [IO.File]::AppendAllText((Join-Path $root 'listener-observations.jsonl'),((@{stage='BEFORE_CLIENT_RELEASE';
        ownedProcessIds=$ownedIds;ownedRows=$ownedRows}|ConvertTo-Json -Depth 5 -Compress)+BTnSTRING))
      $firestoreIdentity.LiveKernelBinding=$job.StillOwns($firestoreIdentity.Identity)
      $null=Assert-P6OwnedListenerSet $listeners $ownedIds $process.Id $firestoreIdentity $java $latchedInternalPort
      Write-NewText (Join-Path $root 'client-association.json') (@{hostPid=$process.Id;clientPid=$clients[0].Observation.ProcessId;
        clientCreationFileTimeUtc=$clients[0].Observation.CreationFileTimeUtc;kernelIdentityValidated=$true;
        nativeWorkflowAccepted=$false}|ConvertTo-Json)
      $process.StandardInput.Write(CLIENTLINE)
      $process.StandardInput.Flush();$clientApproved=$true
    }
`.replace('BTnSTRING',String.fromCharCode(34,96)+'n"').replace('CLIENTLINE','"CLIENT $PlanSha256 $($clients[0].Observation.ProcessId)'+String.fromCharCode(96)+'n"');
  source=replace(source,"    if($listenersApproved -and -not $listenersRechecked -and",gate+"    if($clientApproved -and -not $listenersRechecked -and");
  source=replace(source,"P6_LOCAL_PAIRED_HOST_PASS|SYNTHETIC_ONLY|PERSISTENCE_RETAINED","P6_INTAKE_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP");
  source=replace(source,"cleanup='MATRIX_EXACT_SLOTS_ONLY_PERSISTENCE_RETAINED'","cleanup='NONE_RETAIN_ALL_EVIDENCE'");
  source=replace(source,"# No preparation/probe switch. No download, CLI launcher, credential inheritance or bulk deletion.",
    "# No preparation/probe switch. Fresh isolated local backend only; no Storage, cloud, inherited credentials or deletion.");
  if(/storageJar|storage-rules|STORAGE_JAVA|TEST_NODE|PairedSynthetic|ApprovedExactSyntheticCleanup|PAL_APPROVED_P6_SAME_VERSION/.test(source))denied();
  return Object.freeze({source,manifest:Object.freeze({scope:'INTAKE_SUPERVISOR_SOURCE_ONLY',inputBytes:bytes.length,inputSha256:PIN,
    sourceBytes:Buffer.byteLength(source),sourceSha256:hash(source),supervisorMs:240000,hostMs:210000,
    fixedPorts:Object.freeze([8095,8096,9152,8099]),roles:Object.freeze(['HOST_NODE','FIRESTORE_JAVA','CLIENT_NODE']),
    executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}

