// Derive source only from exact reviewed definitions. Never invoke the runner.
import fs from 'node:fs';
import {digest} from './package6-retained-layout-repair-model.mjs';
const stop=()=>{throw Error('P6_LAYOUT_REPAIR_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)stop();return s.replace(a,()=>b);};
export function buildRetainedLayoutRepairSource(read=name=>fs.readFileSync(new URL(name,import.meta.url))){
  const base=read('package6-upload-flow-runtime-methods-reviewed-tool-run.ps1'),proof=read('package6-upload-flow-runtime-methods-proof.ps1');
  if(base.length!==16301||digest(base)!=='ace567f920eec756e42eddf7c0ffdd6f831770e9de947cb60c695b4473491fb7'||proof.length!==7988||digest(proof)!=='a60a50227ca46a472c8444f737e2d87b07d406bd61fc3ed6c6b18f41ea08c991')stop();
  let p=proof.toString().replaceAll('\r\n','\n').replaceAll('pal-p6-upload-methods-sdk-r01','pal-p6-retained-layout-repair-r01').replaceAll("@('SOURCE','SDK')","@('SOURCE')");
  p=once(p,'@(120000,30000)','@(300000)');
  p=once(p,"$limit=if($Phase -ceq 'SOURCE'){120000}else{30000};$cap=if($Phase -ceq 'SOURCE'){1048576}else{65536}",'$limit=300000;$cap=65536');
  const proofName='package6-retained-layout-repair-proof.ps1',runnerName='package6-retained-layout-repair-run.ps1';
  let s=base.toString().replaceAll('\r\n','\n').replaceAll('ApprovedP6UploadMethodsSdkCheck','ApprovedP6RetainedLayoutRepair')
    .replaceAll('P6_UPLOAD_METHODS_SDK','P6_LAYOUT_REPAIR').replaceAll('pal-p6-upload-methods-sdk-r01','pal-p6-retained-layout-repair-r01')
    .replaceAll('package6-upload-flow-runtime-methods-reviewed-tool-run.ps1',runnerName)
    .replaceAll('package6-upload-flow-runtime-methods-proof.ps1',proofName);
  const guarded=['package6-retained-layout-repair-model.mjs','package6-retained-layout-repair-check.mjs','package6-retained-provider-source.mjs','package6-provider-supervision-hooks.ps1'];
  const rows=guarded.map(name=>{const b=read(name);return{path:'tools/'+name,bytes:b.length,sha256:digest(b)};});
  rows.push({path:'tools/'+proofName,bytes:Buffer.byteLength(p),sha256:digest(p)});
  const a=s.indexOf('  function Require-ReviewSources {'),b=s.indexOf('\n  Require-ReviewSources\n',a);
  if(a<0||b<0||s.indexOf('  function Require-ReviewSources {',a+1)!==-1)stop();
  const pins=rows.map(r=>`    Require-OwnedFile (Join-Path $repo '${r.path.replaceAll('/','\\')}') ${r.bytes} '${r.sha256}'`).join('\n');
  s=s.slice(0,a)+'  function Require-ReviewSources {\n'+pins+'\n  }'+s.slice(b);
  s=once(s,"Import-ReviewedDefinitions (Join-Path $repo 'tools\\"+proofName+"') 7988 'a60a50227ca46a472c8444f737e2d87b07d406bd61fc3ed6c6b18f41ea08c991'",
    `Import-ReviewedDefinitions (Join-Path $repo 'tools\\${proofName}') ${Buffer.byteLength(p)} '${digest(p)}'`);
  const envStart=s.indexOf('  $environment=@{'),envEnd=s.indexOf("  $entry=Join-Path",envStart);if(envStart<0||envEnd<0)stop();
  s=s.slice(0,envStart)+"  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=(Split-Path $node -Parent);'CI'='1';\n"+
    "    'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');\n"+
    "    'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'PAL_P6_PROVIDER_MODE'='NO_RPC'}\n"+s.slice(envEnd);
  s=once(s,'tools\\package6-upload-flow-runtime-methods-check.mjs','tools\\package6-retained-layout-repair-check.mjs');
  const loopStart=s.indexOf('  # Fresh proposed upload r01'),loopEnd=s.indexOf('\n  Require-OwnedFile $hostFile',loopStart);if(loopStart<0||loopEnd<0)stop();
  s=s.slice(0,loopStart)+`  # One restoration worker only. No SDK phase or automatic retry.
  $stage='REPAIR';$phase='SOURCE'
  $nonce=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
  $proof=Invoke-P6ProviderProcessProof -Node $node -Arguments @($entry,'--approved-p6-retained-layout-repair') -Root $root -Phase $phase -Nonce $nonce -Environment $environment
  if([Text.Encoding]::UTF8.GetByteCount(($proof|ConvertTo-Json -Depth 4)) -gt 8192){throw 'P6_PROVIDER_RECEIPT_CAP'}
  Write-Sdk14ProcessReceipt (Join-Path $root 'source.process.json') $proof
  $failure=Get-P6ProviderProofFailure $proof;if($null -ne $failure){throw $failure}
  if($proof.Result.ExitCode -ne 0 -or $proof.Result.StderrLength -ne 0){throw 'P6_PROVIDER_PHASE_FAILED'}
  if([IO.File]::ReadAllText((Join-Path $root 'source.stdout')).Trim() -cne 'P6_LAYOUT_REPAIR_PASS|EMPTY_FILES_7|LINKS_754|SOURCE_FILES_3112|NO_SDK|CLOSURE_PASS'){throw 'P6_PROVIDER_QUALIFICATION_FAILED'}
`+s.slice(loopEnd);
  const headerEnd=s.indexOf('param(');if(headerEnd<0)stop();
  s='# PREPARED ONLY: separately approved local layout repair, not an SDK retry.\n'+
    '# Restores only754 manifest-bound directory links and7 exact empty files.\n'+
    '# One300s owned worker/64KiB streams; no rollback, deletion or dependency install.\n'+s.slice(headerEnd);
  return{runner:s,proof:p,inputs:rows,manifest:{runner:'tools/'+runnerName,runnerBytes:Buffer.byteLength(s),runnerSha256:digest(s),proof:'tools/'+proofName,proofBytes:Buffer.byteLength(p),proofSha256:digest(p),executed:false}};
}
