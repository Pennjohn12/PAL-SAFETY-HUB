// Separate one-run proposal. Does not alter any existing tool pin or execute a host.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_DOCUMENT_REVIEWED_TOOL_SOURCE_DENIED');};
const once=(source,before,after)=>{if(source.split(before).length!==2)return deny();return source.replace(before,()=>after);};
export function buildDocumentReviewedToolRunner(read=()=>fs.readFileSync(new URL('./package6-document-provider-sdk-run.ps1',import.meta.url))){
  const raw=read();
  if(!Buffer.isBuffer(raw)||raw.length!==19388||sha(raw)!=='465dcf591b68dc208cb9817054fa0ba7cd9eab8ef415ea03dab2a9793bb793d2')return deny();
  let source=raw.toString('utf8');
  source=once(source,"param([switch]$ApprovedP6DocumentProviderSdkCheck,[string]$Executor='')",
    "param([switch]$ApprovedP6DocumentProviderSdkCheck,[switch]$ApprovedP6PowerShellCandidate,[string]$Executor='',[string]$SourceSha256='')");
  source=once(source,"if(-not $ApprovedP6DocumentProviderSdkCheck -or $Executor -cne 'CONTROL_ROOM'){Write-Output 'P6_DOCUMENT_PROVIDER_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1}",
    "if(-not $ApprovedP6DocumentProviderSdkCheck -or -not $ApprovedP6PowerShellCandidate -or $Executor -cne 'CONTROL_ROOM' -or $SourceSha256 -cnotmatch '\\A[a-f0-9]{64}\\z'){Write-Output 'P6_DOCUMENT_PROVIDER_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1}\n"+
    "if($PSCommandPath -cne 'C:\\Users\\JVPAN\\OneDrive\\Documents\\GitHub\\PAL-SAFETY-HUB\\tools\\package6-document-provider-reviewed-tool-run.ps1' -or (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $SourceSha256){Write-Output 'P6_DOCUMENT_PROVIDER_SDK_STOP|SOURCE_PIN';exit 1}");
  const tool="Require-OwnedFile $hostFile 301360 '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'";
  source=once(source,"Require-OwnedFile $hostFile 301368 '362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139'",tool);
  source=once(source,'  Require-ReviewSources;Require-ExactWorkspaceAcl $retained;Require-ExactWorkspaceAcl $root',
    '  '+tool+'\n  Require-ReviewSources;Require-ExactWorkspaceAcl $retained;Require-ExactWorkspaceAcl $root');
  source='# ONE-RUN TOOL CANDIDATE: existing November6 cache-only trust evidence reused.\n# Explicit new invocation/tool approval required; no global runtime adoption.\n'+source;
  return Object.freeze({source,manifest:Object.freeze({path:'tools/package6-document-provider-reviewed-tool-run.ps1',bytes:Buffer.byteLength(source),sha256:sha(source),
    approved:false,executed:false,toolAdopted:false,root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-provider-sdk-r01',
    toolBytes:301360,toolSha256:'2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233',
    originalSupervisorSha256:'465dcf591b68dc208cb9817054fa0ba7cd9eab8ef415ea03dab2a9793bb793d2'})});
}
