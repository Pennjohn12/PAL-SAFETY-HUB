// SOURCE PREPARATION ONLY. Does not repair dependencies, adopt a snapshot or run SDK.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const sha=b=>createHash('sha256').update(b).digest('hex');
export const OLD_RETAINED_PIN='6415a5c1aa041e1c3bc43ca612cca8d3d5a69fc0039cf37d6ab2c7d621e3f239';
export const R02_RETAINED_PIN='f2244eb9cb7250f4a6b8811a4246dec663e0a8ef4c3dff712db393e3276d34dc';
const deny=()=>{throw Error('P6_METHODS_R02_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)deny();return s.replace(a,()=>b);};
export function reviewRetainedSnapshotDifference(before,after){
  const {manifestSha256:a,...old}=before,{manifestSha256:b,...next}=after;
  if(a!==OLD_RETAINED_PIN||b!==R02_RETAINED_PIN||sha(JSON.stringify(old))!==a||sha(JSON.stringify(next))!==b)deny();
  const projected=JSON.parse(JSON.stringify(old));
  if(old.totals.entries!==9725||old.totals.skippedFiles!==4043||next.totals.entries!==5719||next.totals.skippedFiles!==37)deny();
  projected.totals.entries=5719;projected.totals.skippedFiles=37;
  if(JSON.stringify(projected)!==JSON.stringify(next))deny();
  return Object.freeze({state:'EXACT_CHANGED_SNAPSHOT_REQUIRES_NEW_APPROVAL',sourceFiles:3112,links:754,sourceBytes:30810774,
    excludedEntryDifference:4006,fullHistoricalLayoutRestored:false,loadedSourceAndAliasGuardsChanged:false,approved:false});
}
export function buildUploadMethodsR02Source(read=name=>fs.readFileSync(new URL(name,import.meta.url))){
  const rows=[['package6-upload-flow-runtime-methods-check.mjs',18395,'5de59e8bc80356204786f2f6ce40a32e06a885ab8bb5054cf84f481c05427033'],
    ['package6-upload-flow-runtime-methods-proof.ps1',7988,'a60a50227ca46a472c8444f737e2d87b07d406bd61fc3ed6c6b18f41ea08c991'],
    ['package6-upload-flow-runtime-methods-reviewed-tool-run.ps1',16301,'ace567f920eec756e42eddf7c0ffdd6f831770e9de947cb60c695b4473491fb7']];
  const raw=rows.map(([n,size,pin])=>{const b=read(n);if(b.length!==size||sha(b)!==pin)deny();return b.toString().replaceAll('\r\n','\n');});
  // Only an explicit new request can authorize this exact snapshot pin.
  // Existing source/alias hashes, denial paths, method cases and caps are untouched.
  const child=once(raw[0].replaceAll('pal-p6-upload-methods-sdk-r01','pal-p6-upload-methods-sdk-r02'),OLD_RETAINED_PIN,R02_RETAINED_PIN);
  const proof=raw[1].replaceAll('pal-p6-upload-methods-sdk-r01','pal-p6-upload-methods-sdk-r02');
  let runner=raw[2].replaceAll('pal-p6-upload-methods-sdk-r01','pal-p6-upload-methods-sdk-r02')
    .replaceAll('package6-upload-flow-runtime-methods-reviewed-tool-run.ps1','package6-upload-methods-r02-run.ps1')
    .replaceAll('package6-upload-flow-runtime-methods-check.mjs','package6-upload-methods-r02-check.mjs')
    .replaceAll('package6-upload-flow-runtime-methods-proof.ps1','package6-upload-methods-r02-proof.ps1');
  runner=once(runner,"18395 '5de59e8bc80356204786f2f6ce40a32e06a885ab8bb5054cf84f481c05427033'",`${Buffer.byteLength(child)} '${sha(child)}'`);
  const oldProof="7988 'a60a50227ca46a472c8444f737e2d87b07d406bd61fc3ed6c6b18f41ea08c991'";
  if(runner.split(oldProof).length!==3)deny();runner=runner.replaceAll(oldProof,`${Buffer.byteLength(proof)} '${sha(proof)}'`);
  return Object.freeze({child,proof,runner,files:Object.freeze([
    {path:'tools/package6-upload-methods-r02-check.mjs',bytes:Buffer.byteLength(child),sha256:sha(child)},
    {path:'tools/package6-upload-methods-r02-proof.ps1',bytes:Buffer.byteLength(proof),sha256:sha(proof)},
    {path:'tools/package6-upload-methods-r02-run.ps1',bytes:Buffer.byteLength(runner),sha256:sha(runner)}]),executed:false});
}
