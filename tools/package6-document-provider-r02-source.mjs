// Fresh source preparation only. Never imports the generated native child.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const sha=value=>createHash('sha256').update(value).digest('hex');
const PINS=Object.freeze({
  'package6-document-provider-check.mjs':[18307,'fb4499d9c6f39c9e136a853e7cf44c33269389df952cd24b3005abe9294a0036'],
  'package6-document-provider-process-proof.ps1':[7988,'e5139a6c8bba3987d8f11757fae7b04b184d657d9269c5675bc9e47283993119'],
  'package6-document-provider-reviewed-tool-run.ps1':[20110,'ee74d44a4d2899c5688a2a3e82828098c863049549c3317988be41caa17fe58c'],
  'package6-retained-source-identity.mjs':[2813,'a56f4918f8f240f24415d38ebb47c22f8d0c96b27cf19933c719c7b65bd64109']
});
const deny=()=>{throw Error('P6_DOCUMENT_R02_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)return deny();return s.replace(a,()=>b);};
const countReplace=(s,a,b,n)=>{if(s.split(a).length!==n+1)return deny();return s.split(a).join(b);};
export function buildDocumentProviderR02(read=name=>fs.readFileSync(new URL('./'+name,import.meta.url))){
  const raw={};for(const [name,[bytes,pin]]of Object.entries(PINS)){const b=read(name);if(!Buffer.isBuffer(b)||b.length!==bytes||sha(b)!==pin)return deny();raw[name]=b.toString('utf8');}
  const identityPin='e65f1674749998c4ff057745a8003fbda48a4fe03a714a6b830e683182c014f8';
  let child=raw['package6-document-provider-check.mjs'];
  child=once(child,"const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-provider-sdk-r01';",
    "import {verifyRetainedSourceIdentity} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-retained-source-identity.mjs';\nconst root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-provider-sdk-r02';");
  child=once(child,"const RETAINED_PIN='6415a5c1aa041e1c3bc43ca612cca8d3d5a69fc0039cf37d6ab2c7d621e3f239';","const RETAINED_IDENTITY_PIN='"+identityPin+"';");
  child=once(child,'export const verifyProviderManifest=(retained,expectedPin=RETAINED_PIN)=>{const {manifestSha256,...body}=retained;if(manifestSha256!==expectedPin||sha(JSON.stringify(body))!==expectedPin)deny();};',
    'export const verifyProviderManifest=retained=>{const checked=verifyRetainedSourceIdentity(retained);if(checked.identitySha256!==RETAINED_IDENTITY_PIN)deny();return checked;};');
  // Existing fixed error renderer still rejects accessor/error-text injection.
  const identityCodes="'IDENTITY_SHAPE','IDENTITY_EXCLUDED_LIMIT','IDENTITY_INTEGRITY','IDENTITY_PIN'";
  child=once(child,"'LOAD_CONTENT_DRIFT','LOAD_GUARD_DENIAL'];","'LOAD_CONTENT_DRIFT','LOAD_GUARD_DENIAL',"+identityCodes+"];");
  child=once(child,"'LOAD_CONTENT_DRIFT','LOAD_GUARD_DENIAL'].includes(d.value)","'LOAD_CONTENT_DRIFT','LOAD_GUARD_DENIAL',"+identityCodes+"].includes(d.value)");
  let proof=once(raw['package6-document-provider-process-proof.ps1'],"$expectedRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-p6-document-provider-sdk-r01'","$expectedRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-p6-document-provider-sdk-r02'");
  proof=once(proof,'# Fresh document r01 proposal:','# Fresh document r02 proposal:');
  let runner=raw['package6-document-provider-reviewed-tool-run.ps1'];
  runner=once(runner,'tools\\package6-document-provider-reviewed-tool-run.ps1','tools\\package6-document-provider-r02-run.ps1');
  runner=once(runner,"$root='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-p6-document-provider-sdk-r01'","$root='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-p6-document-provider-sdk-r02'");
  runner=countReplace(runner,'package6-document-provider-check.mjs','package6-document-provider-r02-check.mjs',2);
  runner=countReplace(runner,'package6-document-provider-process-proof.ps1','package6-document-provider-r02-proof.ps1',2);
  runner=once(runner,"18307 'fb4499d9c6f39c9e136a853e7cf44c33269389df952cd24b3005abe9294a0036'",Buffer.byteLength(child)+" '"+sha(child)+"'");
  runner=countReplace(runner,"7988 'e5139a6c8bba3987d8f11757fae7b04b184d657d9269c5675bc9e47283993119'",Buffer.byteLength(proof)+" '"+sha(proof)+"'",2);
  const own=fs.readFileSync(new URL(import.meta.url));
  const extras=[{path:'tools/package6-retained-source-identity.mjs',bytes:2813,sha256:PINS['package6-retained-source-identity.mjs'][1]},
    {path:'tools/package6-document-provider-r02-source.mjs',bytes:own.length,sha256:sha(own)}];
  const lines=extras.map(p=>"    Require-OwnedFile (Join-Path $repo '"+p.path.replaceAll('/','\\')+"') "+p.bytes+" '"+p.sha256+"'").join('\n');
  runner=once(runner,'  function Require-ReviewSources {\n','  function Require-ReviewSources {\n'+lines+'\n');
  runner=once(runner,'# Fresh proposed document r01 source budget','# Fresh proposed document r02 source budget');
  return Object.freeze({child,proof,runner,manifest:Object.freeze({approved:false,executed:false,rootCreated:false,attemptMarkerCreated:false,
    root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-provider-sdk-r02',identityPin,extraPins:extras,basePins:PINS,
    childBytes:Buffer.byteLength(child),childSha256:sha(child),proofBytes:Buffer.byteLength(proof),proofSha256:sha(proof),runnerBytes:Buffer.byteLength(runner),runnerSha256:sha(runner)})});
}
