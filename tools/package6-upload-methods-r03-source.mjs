// Source-only next-candidate preparation; no SDK/module load or runner invocation.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const sha=b=>createHash('sha256').update(b).digest('hex'),deny=()=>{throw Error('P6_METHODS_R03_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)deny();return s.replace(a,()=>b);};
export function buildUploadMethodsR03Source(read=name=>fs.readFileSync(new URL(name,import.meta.url))){
  const templates=[['package6-upload-methods-r02-check.mjs',18395,'e34442ff6dc4e71874cbf1a46d81d8b1b47724c037ac173bf882fff397bbd8a5'],
    ['package6-upload-methods-r02-proof.ps1',7988,'bf0c2f7019a69350fe9f78461e629b6f0e1b2a18636279c1b4fdeb5bf166df44'],
    ['package6-upload-methods-r02-run.ps1',16242,'8dab5756acc5edc8711b3d86dce94bf366ab686f714d57fc1ab3b399cd68d1b8']];
  const raw=templates.map(([name,n,pin])=>{const b=read(name);if(b.length!==n||sha(b)!==pin)deny();return b.toString();});
  let child=raw[0].replaceAll('pal-p6-upload-methods-sdk-r02','pal-p6-upload-methods-sdk-r03');
  child=once(child,'let stage=\'SCOPE\',sourceTrace,sourceGuard;','let stage=\'SCOPE\',sourceTrace,sourceGuard,networkGuard;');
  child=once(child,'const guard=installNativeSdkNetworkDeny(slots);','const guard=networkGuard=installNativeSdkNetworkDeny(slots);');
  child=once(child,'PRIMARY_(INITIAL|APP|PROVIDER|CREATE|METADATA|OBSERVER_CLOSE|NONE)\\|CLOSURE_(PASS|FAILED)$',
    'PRIMARY_(INITIAL|APP|PROVIDER|CREATE|METADATA|OBSERVER_CLOSE|NONE)\\|CLOSURE_(PASS|FAILED)\\|ASSERTION_(NONE|INSTANCE|BIND|SAVE|RESULT|TAKE|OBSERVATION)$');
  child=once(child,"+counts.gaxMetadata:''));process.exitCode=1;}","+counts.gaxMetadata:'')+'|GUARD_ATTEMPTS_'+(networkGuard?networkGuard.blocked():'UNAVAILABLE'));process.exitCode=1;}");
  const proof=raw[1].replaceAll('pal-p6-upload-methods-sdk-r02','pal-p6-upload-methods-sdk-r03');
  let runner=raw[2].replaceAll('pal-p6-upload-methods-sdk-r02','pal-p6-upload-methods-sdk-r03')
    .replaceAll('package6-upload-methods-r02-check.mjs','package6-upload-methods-r03-check.mjs')
    .replaceAll('package6-upload-methods-r02-proof.ps1','package6-upload-methods-r03-proof.ps1')
    .replaceAll('package6-upload-methods-r02-run.ps1','package6-upload-methods-r03-run.ps1');
  runner=once(runner,"18395 'e34442ff6dc4e71874cbf1a46d81d8b1b47724c037ac173bf882fff397bbd8a5'",`${Buffer.byteLength(child)} '${sha(child)}'`);
  const oldProof="7988 'bf0c2f7019a69350fe9f78461e629b6f0e1b2a18636279c1b4fdeb5bf166df44'";if(runner.split(oldProof).length!==3)deny();runner=runner.replaceAll(oldProof,`${Buffer.byteLength(proof)} '${sha(proof)}'`);
  const qualifier=read('package6-upload-flow-runtime-owned-method-qualifier.mjs');
  runner=once(runner,"5872 'e92407a73a29d9bed65a2a35316ede2447646a3a0c40b9985de1a8988f27232c'",`${qualifier.length} '${sha(qualifier)}'`);
  return Object.freeze({child,proof,runner,qualifier:{bytes:qualifier.length,sha256:sha(qualifier)},files:Object.freeze([
    {path:'tools/package6-upload-methods-r03-check.mjs',bytes:Buffer.byteLength(child),sha256:sha(child)},
    {path:'tools/package6-upload-methods-r03-proof.ps1',bytes:Buffer.byteLength(proof),sha256:sha(proof)},
    {path:'tools/package6-upload-methods-r03-run.ps1',bytes:Buffer.byteLength(runner),sha256:sha(runner)}]),executed:false});
}
