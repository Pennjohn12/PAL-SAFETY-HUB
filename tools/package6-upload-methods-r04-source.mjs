// PROPOSED source-only derivation. Requires a fresh explicit identity-contract
// and one-run approval; no helper/SDK/runner is executed here.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const sha=b=>createHash('sha256').update(b).digest('hex'),deny=()=>{throw Error('P6_METHODS_R04_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)deny();return s.replace(a,()=>b);};
export function buildUploadMethodsR04Source(read=name=>fs.readFileSync(new URL(name,import.meta.url))){
  const templates=[['package6-upload-methods-r03-check.mjs',18553,'4103e7bc4cb04052169467aff2747f7cb5b06d3751f7085a624bf21d92f43163'],
    ['package6-upload-methods-r03-proof.ps1',7988,'3063cdaca9c4224d753c2f555a2575147ce6fe990a6efae06aa95e9b7bee265a'],
    ['package6-upload-methods-r03-run.ps1',16242,'c681de20322c926ea74db0518785a25f5a7d57f39bb7f3c1a8166957cb600728']];
  const raw=templates.map(([n,size,pin])=>{const b=read(n);if(b.length!==size||sha(b)!==pin)deny();return b.toString();});
  let child=raw[0].replaceAll('pal-p6-upload-methods-sdk-r03','pal-p6-upload-methods-sdk-r04');
  child=once(child,"import {createProviderSourceTrace} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-provider-source-trace.mjs';",
    "import {createProviderSourceTrace} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-provider-source-trace.mjs';\nimport {verifyRetainedSourceIdentity} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-retained-source-identity.mjs';");
  child=once(child,"const RETAINED_PIN='f2244eb9cb7250f4a6b8811a4246dec663e0a8ef4c3dff712db393e3276d34dc';",
    "const RETAINED_IDENTITY_PIN='e65f1674749998c4ff057745a8003fbda48a4fe03a714a6b830e683182c014f8';");
  child=once(child,'export const verifyProviderManifest=(retained,expectedPin=RETAINED_PIN)=>{const {manifestSha256,...body}=retained;if(manifestSha256!==expectedPin||sha(JSON.stringify(body))!==expectedPin)deny();};',
    'export const verifyProviderManifest=retained=>{const checked=verifyRetainedSourceIdentity(retained);if(checked.identitySha256!==RETAINED_IDENTITY_PIN)deny();return checked;};');
  child=once(child,"  return 'P6_UPLOAD_METHODS_FAIL|'+fixed+detail+association;",
    "  let identity='';try{const d=Object.getOwnPropertyDescriptor(error??{},'code');if(d&&Object.hasOwn(d,'value')&&['IDENTITY_SHAPE','IDENTITY_INTEGRITY','IDENTITY_PIN','IDENTITY_EXCLUDED_LIMIT'].includes(d.value))identity='|'+d.value;}catch{}\n  return 'P6_UPLOAD_METHODS_FAIL|'+fixed+detail+identity+association;");
  child=once(child,'verifyProviderManifest(retained);const summary={bundleSha256:sha(JSON.stringify(bundle)),retainedSha256:retained.manifestSha256};',
    'const identity=verifyProviderManifest(retained);const summary={bundleSha256:sha(JSON.stringify(bundle)),retainedSha256:retained.manifestSha256,retainedIdentitySha256:identity.identitySha256};');
  const proof=raw[1].replaceAll('pal-p6-upload-methods-sdk-r03','pal-p6-upload-methods-sdk-r04');
  let runner=raw[2].replaceAll('pal-p6-upload-methods-sdk-r03','pal-p6-upload-methods-sdk-r04')
    .replaceAll('package6-upload-methods-r03-check.mjs','package6-upload-methods-r04-check.mjs')
    .replaceAll('package6-upload-methods-r03-proof.ps1','package6-upload-methods-r04-proof.ps1')
    .replaceAll('package6-upload-methods-r03-run.ps1','package6-upload-methods-r04-run.ps1');
  runner=once(runner,'[switch]$ApprovedP6PowerShellCandidate,','[switch]$ApprovedP6PowerShellCandidate,[switch]$ApprovedP6RetainedSourceIdentity,');
  runner=once(runner,'-not $ApprovedP6PowerShellCandidate -or','-not $ApprovedP6PowerShellCandidate -or -not $ApprovedP6RetainedSourceIdentity -or');
  runner=once(runner,"18553 '4103e7bc4cb04052169467aff2747f7cb5b06d3751f7085a624bf21d92f43163'",`${Buffer.byteLength(child)} '${sha(child)}'`);
  const oldProof="7988 '3063cdaca9c4224d753c2f555a2575147ce6fe990a6efae06aa95e9b7bee265a'";if(runner.split(oldProof).length!==3)deny();runner=runner.replaceAll(oldProof,`${Buffer.byteLength(proof)} '${sha(proof)}'`);
  const identity=read('package6-retained-source-identity.mjs');
  runner=once(runner,'  function Require-ReviewSources {',`  function Require-ReviewSources {\n    Require-OwnedFile (Join-Path $repo 'tools\\package6-retained-source-identity.mjs') ${identity.length} '${sha(identity)}'`);
  return Object.freeze({child,proof,runner,identity:{bytes:identity.length,sha256:sha(identity)},files:Object.freeze([
    {path:'tools/package6-upload-methods-r04-check.mjs',bytes:Buffer.byteLength(child),sha256:sha(child)},
    {path:'tools/package6-upload-methods-r04-proof.ps1',bytes:Buffer.byteLength(proof),sha256:sha(proof)},
    {path:'tools/package6-upload-methods-r04-run.ps1',bytes:Buffer.byteLength(runner),sha256:sha(runner)}]),executed:false});
}
