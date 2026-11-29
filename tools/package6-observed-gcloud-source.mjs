// SOURCE ONLY. Capture one newly observed SDK entry for review, never execute
// it. Fingerprint observation is NOT adoption or interpreter-chain qualification.
import {createHash} from 'node:crypto';
import {P6_EXISTING_PRIVATE_NODE,inspectP6ExistingPrivateNode} from './package6-existing-private-node-check.mjs';
export const P6_OBSERVED_GCLOUD_ENTRY=Object.freeze({path:'/usr/lib/google-cloud-sdk/bin/gcloud',bytes:6494,
  sha256:'03d163265c038e9a67b0760ed98de9b5970c4c9d172dbfec03384939d02d4800'});
export function captureP6ObservedGcloudEntry({io,hash}){
  const P=P6_OBSERVED_GCLOUD_ENTRY;let stage='DIRECTORIES';
  const stop=()=>{throw 0;};
  try{
    const paths=['/usr','/usr/lib','/usr/lib/google-cloud-sdk','/usr/lib/google-cloud-sdk/bin'];
    const dirs=()=>paths.map(path=>{const s=io.lstatSync(path,{bigint:true});if(!s.isDirectory()||s.isSymbolicLink()||s.uid!==0n||(s.mode&0o022n)!==0n||io.realpathSync(path)!==path)stop();return s;});
    const before=dirs();stage='ENTRY_STAT';const a=io.lstatSync(P.path,{bigint:true});
    if(!a.isFile()||a.isSymbolicLink()||a.uid!==0n||(a.mode&0o022n)!==0n||a.size!==BigInt(P.bytes)||io.realpathSync(P.path)!==P.path)stop();
    stage='ENTRY_READ';const bytes=io.readFileSync(P.path),b=io.lstatSync(P.path,{bigint:true});
    if(bytes.byteLength!==P.bytes||io.realpathSync(P.path)!==P.path)stop();
    for(const key of ['ino','dev','size','uid','mode','mtimeNs','ctimeNs'])if(a[key]!==b[key])stop();
    stage='ENTRY_HASH';if(hash(bytes)!==P.sha256)stop();
    const after=dirs();stage='DIR_STABLE';
    for(let i=0;i<before.length;i++)for(const key of ['ino','dev','uid','mode'])if(before[i][key]!==after[i][key])stop();
    return Object.freeze({status:'PINNED_ENTRY_SOURCE_ONLY',bytes:P.bytes,sha256:P.sha256,sourceBase64:bytes.toString('base64'),executed:false,toolchainQualified:false});
  }catch{return Object.freeze({status:'DENIED',stage,executed:false,toolchainQualified:false});}
}
export function buildP6ObservedGcloudSourceCapture(){
  const javascript=`(async()=>{try{
const fs=await import('node:fs'),{createHash}=await import('node:crypto'),hash=b=>createHash('sha256').update(b).digest('hex');
const P6_EXISTING_PRIVATE_NODE=${JSON.stringify(P6_EXISTING_PRIVATE_NODE)},P6_OBSERVED_GCLOUD_ENTRY=${JSON.stringify(P6_OBSERVED_GCLOUD_ENTRY)};
if(process.argv.length!==1||Object.keys(process.env).some(k=>!['PWD','SHLVL','_'].includes(k)))throw 0;
const check=${inspectP6ExistingPrivateNode.toString()},capture=${captureP6ObservedGcloudEntry.toString()};
const admitted=check({runtime:{platform:process.platform,version:process.version,execPath:process.execPath,uid:process.getuid?.()},io:fs,hash});
if(admitted.status!=='NODE_SUBSET_VERIFIED_ONLY'){console.log('P6_GCLOUD_SOURCE_R01|STOP|PRIVATE_NODE|DONE');process.exitCode=1;return;}
const result=capture({io:fs,hash}),line='P6_GCLOUD_SOURCE_R01|'+JSON.stringify(result)+'|DONE';if(Buffer.byteLength(line)+1>12288)throw 0;console.log(line);if(result.status!=='PINNED_ENTRY_SOURCE_ONLY')process.exitCode=1;
}catch{console.log('P6_GCLOUD_SOURCE_R01|STOP|HOST_OR_OUTPUT|DONE');process.exitCode=1;}})();`;
  const command='(if [ -z "${BASH_VERSION-}" ]; then printf "%s\\n" P6_GCLOUD_SOURCE_R01_STOP_BASH; else exec -c '+P6_EXISTING_PRIVATE_NODE.node+' --input-type=module -e '+"'"+javascript.replaceAll("'","'\\''")+"'; fi)";
  return Object.freeze({javascript,command,commandBytes:Buffer.byteLength(command),commandSha256:createHash('sha256').update(command).digest('hex'),executionReady:false});
}
