// Source-only successor for the create-only issuer delta. Never invoke a child,
// initialize SDKs, create evidence roots or consume an execution approval here.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDocumentProviderR03} from './package6-document-provider-r03-source.mjs';
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_DOCUMENT_R04_SOURCE_DENIED');};
const once=(source,before,after)=>{if(source.split(before).length!==2)return deny();return source.replace(before,()=>after);};
const many=(source,before,after,count)=>{if(source.split(before).length!==count+1)return deny();return source.split(before).join(after);};
const BASE=[4448,'21355a87745ed37bc0c346d3642e66d155e4f62f6bf1be96c96e25a61c996967'];
const BUNDLE='0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7';
const read=name=>fs.readFileSync(new URL('./'+name,import.meta.url));
export function buildDocumentProviderR04(reader=read){
  const base=reader('package6-document-provider-r03-source.mjs');
  if(!Buffer.isBuffer(base)||base.length!==BASE[0]||sha(base)!==BASE[1])return deny();
  // Reuse the reviewed generator, not rewrite/overwrite its consumed r03 files.
  const prior=buildDocumentProviderR03(reader);
  if(prior.manifest.bundleSha256!==BUNDLE||prior.manifest.files.length!==44||prior.manifest.routes!==11)return deny();
  const child=once(prior.child,"pal-p6-document-provider-sdk-r03';","pal-p6-document-provider-sdk-r04';");
  let proof=once(prior.proof,"pal-p6-document-provider-sdk-r03'","pal-p6-document-provider-sdk-r04'");
  proof=once(proof,'# Fresh document r03 proposal:','# Fresh document r04 proposal:');
  let runner=once(prior.runner,'tools\\package6-document-provider-r03-run.ps1','tools\\package6-document-provider-r04-run.ps1');
  runner=once(runner,"pal-p6-document-provider-sdk-r03'","pal-p6-document-provider-sdk-r04'");
  runner=many(runner,'package6-document-provider-r03-check.mjs','package6-document-provider-r04-check.mjs',2);
  runner=many(runner,'package6-document-provider-r03-proof.ps1','package6-document-provider-r04-proof.ps1',2);
  runner=once(runner,prior.manifest.childBytes+" '"+prior.manifest.childSha256+"'",Buffer.byteLength(child)+" '"+sha(child)+"'");
  runner=many(runner,prior.manifest.proofBytes+" '"+prior.manifest.proofSha256+"'",Buffer.byteLength(proof)+" '"+sha(proof)+"'",2);
  runner=once(runner,'# Fresh proposed document r03 source budget','# Fresh proposed document r04 source budget');
  runner=once(runner,'fresh upload r01 root','fresh document r04 root');
  const own=reader('package6-document-provider-r04-source.mjs');if(!Buffer.isBuffer(own)||own.length>16384)return deny();
  const selfPin={path:'tools/package6-document-provider-r04-source.mjs',bytes:own.length,sha256:sha(own)};
  runner=once(runner,'  function Require-ReviewSources {\n',"  function Require-ReviewSources {\n    Require-OwnedFile (Join-Path $repo 'tools\\package6-document-provider-r04-source.mjs') "+selfPin.bytes+" '"+selfPin.sha256+"'\n");
  return Object.freeze({child,proof,runner,manifest:Object.freeze({
    state:'SOURCE_PREPARED_NOT_APPROVED_NOT_EXECUTED',approved:false,executed:false,rootCreated:false,attemptMarkerCreated:false,
    root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-provider-sdk-r04',bundleSha256:BUNDLE,
    files:prior.manifest.files,routes:11,extraPins:Object.freeze([...prior.manifest.extraPins,selfPin]),
    generatorPin:BASE,basePins:prior.manifest.basePins,
    childBytes:Buffer.byteLength(child),childSha256:sha(child),proofBytes:Buffer.byteLength(proof),proofSha256:sha(proof),
    runnerBytes:Buffer.byteLength(runner),runnerSha256:sha(runner),
    sourceLimitMs:120000,sdkLimitMs:30000,sourceBytesPerStream:1048576,sdkBytesPerStream:65536,
    credit:'Native provider binding/registration/disabled denials ONLY if later separately approved and passed. Not enabled create-only semantics or full document journey.'
  })});
}
