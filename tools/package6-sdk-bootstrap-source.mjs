// SOURCE ONLY: one finite read-only bootstrap observation. Never execute any
// observed shell, Python, SDK/helper source or credentials. No native defaults.
import {createHash} from 'node:crypto';
import {inspectP6ExistingPrivateNode,P6_EXISTING_PRIVATE_NODE} from './package6-existing-private-node-check.mjs';
export const P6_SDK_BOOTSTRAP_PINS=Object.freeze({
  entry:'/usr/lib/google-cloud-sdk/bin/gcloud',entryBytes:6494,entryHash:'03d163265c038e9a67b0760ed98de9b5970c4c9d172dbfec03384939d02d4800',
  python:'/usr/bin/python3.12',pythonBytes:8020928,pythonHash:'e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f'
});
export function observeP6SDKBootstrap({io,hash,compress}){
  const P=P6_SDK_BOOTSTRAP_PINS,files=[];let stage='DIRECTORIES';
  const stop=()=>{throw 0;};
  try{
    const paths=['/usr','/usr/lib','/usr/lib/google-cloud-sdk','/usr/lib/google-cloud-sdk/bin','/usr/lib/google-cloud-sdk/lib','/usr/bin'];
    const dirs=()=>paths.map(path=>{const s=io.lstatSync(path,{bigint:true});if(!s.isDirectory()||s.isSymbolicLink()||s.uid!==0n||(s.mode&0o022n)!==0n||io.realpathSync(path)!==path)stop();return s;});
    const before=dirs();
    const snapshot=(path,max,pin)=>{
      const a=io.lstatSync(path,{bigint:true});
      if(!a.isFile()||a.isSymbolicLink()||a.uid!==0n||(a.mode&0o022n)!==0n||a.size<1n||a.size>BigInt(max)||io.realpathSync(path)!==path)stop();
      const bytes=io.readFileSync(path),b=io.lstatSync(path,{bigint:true});
      if(BigInt(bytes.byteLength)!==a.size||io.realpathSync(path)!==path)stop();
      for(const key of ['ino','dev','size','uid','mode','mtimeNs','ctimeNs'])if(a[key]!==b[key])stop();
      const sha256=hash(bytes);if(pin&&(bytes.byteLength!==pin.bytes||sha256!==pin.sha256))stop();
      return {bytes,row:{path,bytes:bytes.byteLength,sha256}};
    };
    stage='GCLOUD_PIN';files.push(snapshot(P.entry,P.entryBytes,{bytes:P.entryBytes,sha256:P.entryHash}).row);
    stage='PYTHON_PIN';files.push(snapshot(P.python,P.pythonBytes,{bytes:P.pythonBytes,sha256:P.pythonHash}).row);
    stage='SHELL_LINK';
    const bin=io.lstatSync('/bin',{bigint:true}),link=io.lstatSync('/bin/sh',{bigint:true});
    if(!bin.isSymbolicLink()||bin.uid!==0n||io.realpathSync('/bin')!=='/usr/bin'||!link.isSymbolicLink()||link.uid!==0n)stop();
    const shell=io.realpathSync('/bin/sh');if(!['/usr/bin/dash','/usr/bin/bash'].includes(shell))stop();
    stage='SHELL';files.push(snapshot(shell,4194304).row);
    stage='SHELL_STABLE';
    for(const [path,old]of [['/bin',bin],['/bin/sh',link]]){const current=io.lstatSync(path,{bigint:true});for(const key of ['ino','dev','size','uid','mode','mtimeNs','ctimeNs'])if(old[key]!==current[key])stop();}
    if(io.realpathSync('/bin')!=='/usr/bin'||io.realpathSync('/bin/sh')!==shell)stop();
    for(const path of ['/usr/bin/readlink','/usr/bin/dirname']){stage=path.endsWith('readlink')?'READLINK':'DIRNAME';files.push(snapshot(path,2097152).row);}
    stage='SDK_VERSION';const version=snapshot('/usr/lib/google-cloud-sdk/VERSION',128);
    const text=version.bytes.toString('utf8');if(!/^[0-9]{1,5}\.[0-9]{1,3}\.[0-9]{1,3}\r?\n?$/.test(text))stop();
    files.push({...version.row,versionFileValue:text.replace(/\r?\n$/,'')});
    stage='PY_MAIN';const main=snapshot('/usr/lib/google-cloud-sdk/lib/gcloud.py',32768);
    // Compress DATA only to reduce terminal recovery overhead. No SDK import or
    // source evaluation; receiver must cap decompression and verify raw hash.
    files.push({...main.row,compression:'gzip',sourceGzipBase64:compress(main.bytes).toString('base64')});
    const after=dirs();stage='DIR_STABLE';
    for(let i=0;i<before.length;i++)for(const key of ['ino','dev','mode','uid'])if(before[i][key]!==after[i][key])stop();
    return {status:'BOOTSTRAP_FILES_ONLY',files,executed:false,selectedInterpreterEstablished:false,toolchainQualified:false};
  }catch{return {status:'PARTIAL_OR_DENIED',stage,files:files.map(({sourceGzipBase64,compression,...row})=>row),executed:false,selectedInterpreterEstablished:false,toolchainQualified:false};}
}
export function buildP6SDKBootstrapObservation(){
  const javascript=`(async()=>{try{
const fs=await import('node:fs'),{createHash}=await import('node:crypto'),{gzipSync}=await import('node:zlib'),hash=b=>createHash('sha256').update(b).digest('hex');
const P6_EXISTING_PRIVATE_NODE=${JSON.stringify(P6_EXISTING_PRIVATE_NODE)},P6_SDK_BOOTSTRAP_PINS=${JSON.stringify(P6_SDK_BOOTSTRAP_PINS)};
if(process.argv.length!==1||Object.keys(process.env).some(k=>!['PWD','SHLVL','_'].includes(k)))throw 0;
const check=${inspectP6ExistingPrivateNode.toString()},observe=${observeP6SDKBootstrap.toString()};
const admitted=check({runtime:{platform:process.platform,version:process.version,execPath:process.execPath,uid:process.getuid?.()},io:fs,hash});
if(admitted.status!=='NODE_SUBSET_VERIFIED_ONLY'){console.log('P6_SDK_BOOTSTRAP_R01|STOP|PRIVATE_NODE|DONE');process.exitCode=1;return;}
const result=observe({io:fs,hash,compress:gzipSync}),line='P6_SDK_BOOTSTRAP_R01|'+JSON.stringify(result)+'|DONE';if(Buffer.byteLength(line)+1>65536)throw 0;console.log(line);if(result.status!=='BOOTSTRAP_FILES_ONLY')process.exitCode=1;
}catch{console.log('P6_SDK_BOOTSTRAP_R01|STOP|HOST_OR_OUTPUT|DONE');process.exitCode=1;}})();`;
  const command='(if [ -z "${BASH_VERSION-}" ]; then printf "%s\\n" P6_SDK_BOOTSTRAP_R01_STOP_BASH; else exec -c '+P6_EXISTING_PRIVATE_NODE.node+' --input-type=module -e '+"'"+javascript.replaceAll("'","'\\''")+"'; fi)";
  return Object.freeze({javascript,command,commandBytes:Buffer.byteLength(command),commandSha256:createHash('sha256').update(command).digest('hex'),executionReady:false});
}
