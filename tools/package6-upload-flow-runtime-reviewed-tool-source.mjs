// Separate proposal ONLY: existing runners keep their original tool pins.
// No executable adoption, process/root creation or SDK evaluation at build.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const sha=b=>createHash('sha256').update(b).digest('hex');
const denied=()=>{throw Error('P6_REVIEWED_TOOL_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)return denied();return s.replace(a,()=>b);};
export function buildUploadReviewedToolRunner(read=()=>fs.readFileSync(new URL('./package6-upload-flow-runtime-methods-run.ps1',import.meta.url))){
  const raw=read();
  if(!Buffer.isBuffer(raw)||raw.length!==15568||sha(raw)!=='5df3fb3334cb9c3c09bc8dd3a40dcf0aa4ff685179213dd7665c5c53b9e45536')return denied();
  let source=raw.toString('utf8');
  source=once(source,"param([switch]$ApprovedP6UploadMethodsSdkCheck,[string]$Executor='')",
    "param([switch]$ApprovedP6UploadMethodsSdkCheck,[switch]$ApprovedP6PowerShellCandidate,[string]$Executor='',[string]$SourceSha256='')");
  source=once(source,"if(-not $ApprovedP6UploadMethodsSdkCheck -or $Executor -cne 'CONTROL_ROOM'){Write-Output 'P6_UPLOAD_METHODS_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1}",
    "if(-not $ApprovedP6UploadMethodsSdkCheck -or -not $ApprovedP6PowerShellCandidate -or $Executor -cne 'CONTROL_ROOM' -or $SourceSha256 -cnotmatch '\\A[a-f0-9]{64}\\z'){Write-Output 'P6_UPLOAD_METHODS_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1}\n"+
    "if($PSCommandPath -cne 'C:\\Users\\JVPAN\\OneDrive\\Documents\\GitHub\\PAL-SAFETY-HUB\\tools\\package6-upload-flow-runtime-methods-reviewed-tool-run.ps1' -or (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $SourceSha256){Write-Output 'P6_UPLOAD_METHODS_SDK_STOP|SOURCE_PIN';exit 1}");
  source=once(source,"Require-OwnedFile $hostFile 301368 '362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139'",
    "Require-OwnedFile $hostFile 301360 '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'");
  source=once(source,'  Require-ReviewSources;Require-ExactWorkspaceAcl $retained;Require-ExactWorkspaceAcl $root',
    "  Require-OwnedFile $hostFile 301360 '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'\n  Require-ReviewSources;Require-ExactWorkspaceAcl $retained;Require-ExactWorkspaceAcl $root");
  source='\u0023 ONE-RUN TOOL-ADOPTION CANDIDATE: reviewed cache-only Windows trust status0;\n\u0023 requires explicit separate runtime-candidate approval, not inherited permission.\n'+source;
  return Object.freeze({source,manifest:Object.freeze({path:'tools/package6-upload-flow-runtime-methods-reviewed-tool-run.ps1',bytes:Buffer.byteLength(source),sha256:sha(source),
    approved:false,executed:false,toolAdopted:false,sourcePinArgumentRequired:true,
    powerShell:{bytes:301360,sha256:'2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233',windowsCacheOnlyTrustStatus:'00000000'},
    scope:'ONE_LOCAL_METHODS_CHECK_ONLY_NOT_GLOBAL_TOOL_ADOPTION_OR_DEPLOYMENT',root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-methods-sdk-r01'})});
}
