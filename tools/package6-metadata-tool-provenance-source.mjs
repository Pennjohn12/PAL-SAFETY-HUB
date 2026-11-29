// SOURCE ONLY. No native fs/process/credential APIs at import or construction.
// Future observation must be separately approved; never runs gcloud/Python.
import {createHash} from 'node:crypto';
import {inspectP6ExistingPrivateNode,P6_EXISTING_PRIVATE_NODE} from './package6-existing-private-node-check.mjs';
export const P6_METADATA_TOOL_OBSERVATION=Object.freeze({
  gcloud:'/usr/lib/google-cloud-sdk/bin/gcloud',gcloudBytes:5962,
  gcloudSha256:'8628b9f971d07c5e52fd2c6d469ee4a0940c75eb51820d628c3dd068981bd260',
  python:'/usr/bin/python3',pythonMaxBytes:33554432
});
export function observeP6MetadataToolFiles({io,hash}){
  const P=P6_METADATA_TOOL_OBSERVATION;let stage='DIRECTORIES';
  const fail=()=>{throw 0;};
  try{
    const dirs=['/usr','/usr/lib','/usr/lib/google-cloud-sdk','/usr/lib/google-cloud-sdk/bin','/usr/bin'];
    const before=dirs.map(path=>{const s=io.lstatSync(path,{bigint:true});if(!s.isDirectory()||s.isSymbolicLink()||s.uid!==0n||(s.mode&0o022n)!==0n||io.realpathSync(path)!==path)fail();return s;});
    const snapshot=(path,max)=>{
      const a=io.lstatSync(path,{bigint:true});
      if(!a.isFile()||a.isSymbolicLink()||a.uid!==0n||(a.mode&0o022n)!==0n||a.size<1n||a.size>BigInt(max)||io.realpathSync(path)!==path)fail();
      const bytes=io.readFileSync(path),b=io.lstatSync(path,{bigint:true});
      if(BigInt(bytes.byteLength)!==a.size||io.realpathSync(path)!==path)fail();
      for(const key of ['ino','dev','size','mode','uid','mtimeNs','ctimeNs'])if(a[key]!==b[key])fail();
      return {bytes,size:bytes.byteLength,sha256:hash(bytes)};
    };
    stage='GCLOUD';const gcloud=snapshot(P.gcloud,65536);
    // Source disclosed ONLY for the previously recorded exact official entry.
    // A changed entry yields a bounded fingerprint and no unknown source dump.
    const known=gcloud.size===P.gcloudBytes&&gcloud.sha256===P.gcloudSha256;
    stage='PYTHON_LINK';const link=io.lstatSync(P.python,{bigint:true});
    if(!link.isSymbolicLink()||link.uid!==0n)fail();
    const target=io.realpathSync(P.python);if(!/^\/usr\/bin\/python3\.[0-9]{1,2}$/.test(target))fail();
    stage='PYTHON';const python=snapshot(target,P.pythonMaxBytes),afterLink=io.lstatSync(P.python,{bigint:true});
    for(const key of ['ino','dev','size','mode','uid','mtimeNs','ctimeNs'])if(link[key]!==afterLink[key])fail();
    if(io.realpathSync(P.python)!==target)fail();
    stage='DIR_STABLE';for(let i=0;i<dirs.length;i++){const s=io.lstatSync(dirs[i],{bigint:true});if(io.realpathSync(dirs[i])!==dirs[i])fail();for(const key of ['ino','dev','mode','uid'])if(before[i][key]!==s[key])fail();}
    return Object.freeze({status:'TOOL_FILES_OBSERVED_ONLY',gcloud:Object.freeze({bytes:gcloud.size,sha256:gcloud.sha256,knownEntry:known,
      ...(known?{sourceBase64:gcloud.bytes.toString('base64')}:{})}),
      python:Object.freeze({target,bytes:python.size,sha256:python.sha256,executed:false}),
      selectedInterpreterEstablished:false,toolchainQualified:false,credentialsAccessed:false});
  }catch{return Object.freeze({status:'DENIED',stage,toolchainQualified:false,credentialsAccessed:false});}
}
export function buildP6MetadataToolProvenanceObservation(){
  const javascript=`(async()=>{try{
const fs=await import('node:fs'),{createHash}=await import('node:crypto'),hash=b=>createHash('sha256').update(b).digest('hex');
const P6_EXISTING_PRIVATE_NODE=${JSON.stringify(P6_EXISTING_PRIVATE_NODE)},P6_METADATA_TOOL_OBSERVATION=${JSON.stringify(P6_METADATA_TOOL_OBSERVATION)};
if(process.argv.length!==1||Object.keys(process.env).some(k=>!['PWD','SHLVL','_'].includes(k)))throw 0;
const check=${inspectP6ExistingPrivateNode.toString()},observe=${observeP6MetadataToolFiles.toString()};
const admitted=check({runtime:{platform:process.platform,version:process.version,execPath:process.execPath,uid:process.getuid?.()},io:fs,hash});
if(admitted.status!=='NODE_SUBSET_VERIFIED_ONLY'){console.log('P6_METADATA_TOOL_FILES_R01|STOP|PRIVATE_NODE|DONE');process.exitCode=1;return;}
const result=observe({io:fs,hash});const line='P6_METADATA_TOOL_FILES_R01|'+JSON.stringify(result)+'|DONE';if(Buffer.byteLength(line)+1>12288)throw 0;console.log(line);if(result.status!=='TOOL_FILES_OBSERVED_ONLY')process.exitCode=1;
}catch{console.log('P6_METADATA_TOOL_FILES_R01|STOP|HOST_OR_OUTPUT|DONE');process.exitCode=1;}})();`;
  const node=P6_EXISTING_PRIVATE_NODE.node;
  const command='(if [ -z "${BASH_VERSION-}" ]; then printf "%s\\n" P6_METADATA_TOOL_FILES_R01_STOP_BASH; else exec -c '+node+' --input-type=module -e '+"'"+javascript.replaceAll("'","'\\''")+"'; fi)";
  return Object.freeze({javascript,command,commandBytes:Buffer.byteLength(command),commandSha256:createHash('sha256').update(command).digest('hex'),executionReady:false});
}
