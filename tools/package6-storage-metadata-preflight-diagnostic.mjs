// PURE diagnostic extraction of the exact r01 native preflight guards. No
// import/IO/timer/process/credential at module load. Trusted IO/hash ports only.
// Not a worker launch, runtime qualification, cleanup or replacement authority.
import {createHash} from 'node:crypto';
export function inspectP6MetadataPreflight(options){
  const ROOT='/home/jvpanettiere/pal-p6-storage-target-metadata-r01';
  const NODE={path:'/usr/local/nvm/versions/node/v26.13.0/bin/node',bytes:150319296,
    sha256:'0adde40d1b7dfa57c8bc83cbc319758c3ec6ebba21363bb2fa752ea6b267ad1b'};
  let stage='INPUT',runtime,manifest,io,hash;
  const stop=()=>{throw 0;};
  const snapshot=(pin,uid,label)=>{
    stage=label+'_REALPATH';if(io.realpathSync(pin.path)!==pin.path)stop();
    stage=label+'_STAT';const a=io.lstatSync(pin.path,{bigint:true});
    stage=label+'_TYPE';if(!a.isFile()||a.isSymbolicLink())stop();
    stage=label+'_SIZE';if(a.size!==BigInt(pin.bytes))stop();
    stage=label+'_MODE';if((a.mode&0o022n)!==0n)stop();
    stage=label+'_OWNER_PRIVATE';if(uid!==undefined&&(a.uid!==BigInt(uid)||(a.mode&0o077n)!==0n))stop();
    stage=label+'_READ';const bytes=io.readFileSync(pin.path);
    stage=label+'_RESTAT';const b=io.lstatSync(pin.path,{bigint:true});
    stage=label+'_STABLE';if(bytes.byteLength!==pin.bytes||a.ino!==b.ino||a.dev!==b.dev||a.size!==b.size||a.mtimeNs!==b.mtimeNs||io.realpathSync(pin.path)!==pin.path)stop();
    stage=label+'_HASH';if(hash(bytes)!==pin.sha256)stop();
  };
  try{
    if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==4)stop();
    const values=['runtime','manifest','io','hash'].map(key=>{const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value'))stop();return d.value;});
    [runtime,manifest,io,hash]=values;
    if(!runtime||!io||typeof hash!=='function')stop();
    stage='HOST_PLATFORM';
    if(runtime.platform!=='linux')stop();stage='HOST_VERSION';if(runtime.version!=='v26.13.0')stop();
    stage='HOST_EXEC';if(runtime.execPath!==NODE.path)stop();
    const uid=runtime.uid;stage='HOST_UID';if(!Number.isSafeInteger(uid)||uid===0)stop();
    stage='MANIFEST';if(!manifest||Object.getPrototypeOf(manifest)!==Object.prototype||Object.keys(manifest).length!==2||manifest.root!==ROOT||!Array.isArray(manifest.files)||manifest.files.length!==3)stop();
    for(const [index,dir] of ['/home','/home/jvpanettiere',ROOT].entries()){
      stage='DIR'+index+'_STAT';const s=io.lstatSync(dir);
      stage='DIR'+index+'_TYPE';if(!s.isDirectory()||s.isSymbolicLink())stop();
      stage='DIR'+index+'_MODE';if((s.mode&0o022)!==0)stop();
    }
    stage='ROOT_STAT';const root=io.lstatSync(ROOT);
    stage='ROOT_OWNER';if(root.uid!==uid)stop();stage='ROOT_PRIVATE';if((root.mode&0o077)!==0)stop();
    const expected=[ROOT+'/worker.mjs',ROOT+'/collector.mjs',ROOT+'/worker-contract.mjs'];
    for(let index=0;index<expected.length;index++){
      stage='FILE'+index+'_PIN';const pin=manifest.files[index];
      if(!pin||Object.getPrototypeOf(pin)!==Object.prototype||Object.keys(pin).length!==3||pin.path!==expected[index]||!Number.isSafeInteger(pin.bytes)||pin.bytes<1||pin.bytes>65536||!/^\w{64}$/.test(pin.sha256)||!/^[a-f0-9]{64}$/.test(pin.sha256))stop();
      snapshot(pin,uid,'FILE'+index);
    }
    snapshot(NODE,undefined,'NODE');
    return Object.freeze({status:'GUARDS_PASS_ONLY',stage:'COMPLETE',workerLaunched:false,executionQualified:false});
  }catch{return Object.freeze({status:'DENIED',stage,workerLaunched:false,executionQualified:false});}
}
export function buildP6MetadataPreflightReadOnlyDiagnostic(){
  const root='/home/jvpanettiere/pal-p6-storage-target-metadata-r01';
  const names=['supervisor.mjs','linux-ports.mjs','collector.mjs','worker-contract.mjs','worker.mjs','ATTEMPT_CONSUMED.json','supervisor-receipt.json','qualification.json'];
  const files=[
    {path:root+'/worker.mjs',bytes:804,sha256:'239e8d75508a15e639d0fd0ab055c3e6bc04aa365325372ee619117f2b8e2cba'},
    {path:root+'/collector.mjs',bytes:6726,sha256:'4bf761c0b0dd551700fdcb993e3fc066a8491b3ac8402a44ac5774125aeb5f89'},
    {path:root+'/worker-contract.mjs',bytes:3842,sha256:'5038defeb55c1c75200f2c739bb2f07b451a4f4fdf524e5d2d2b94ef29a784c7'}
  ];
  const node='/usr/local/nvm/versions/node/v26.13.0/bin/node',nodeHash='0adde40d1b7dfa57c8bc83cbc319758c3ec6ebba21363bb2fa752ea6b267ad1b';
  const javascript=`(async()=>{let phase='HOST';try{
const fs=await import('node:fs'),{createHash}=await import('node:crypto'),hash=b=>createHash('sha256').update(b).digest('hex');
const stop=()=>{throw 0;},node=${JSON.stringify(node)},root=${JSON.stringify(root)};
if(process.platform!=='linux'||process.version!=='v26.13.0'||process.execPath!==node||typeof process.getuid!=='function'||process.getuid()===0||Object.keys(process.env).some(k=>!['PWD','SHLVL','_'].includes(k)))stop();
const a=fs.lstatSync(node,{bigint:true});if(!a.isFile()||a.isSymbolicLink()||a.size!==150319296n||fs.realpathSync(node)!==node)stop();
let binary=fs.readFileSync(node);const b=fs.lstatSync(node,{bigint:true});if(binary.byteLength!==150319296||a.ino!==b.ino||a.dev!==b.dev||a.size!==b.size||a.mtimeNs!==b.mtimeNs||hash(binary)!==${JSON.stringify(nodeHash)})stop();binary=null;
phase='ROOT';const s=fs.lstatSync(root);if(!s.isDirectory()||s.isSymbolicLink()||s.uid!==process.getuid()||(s.mode&0o777)!==0o700||fs.realpathSync(root)!==root)stop();
phase='PRESENCE';const names=${JSON.stringify(names)},present=[];
for(const name of names){try{const stat=fs.lstatSync(root+'/'+name);if(!stat.isFile()||stat.isSymbolicLink()||stat.uid!==process.getuid())stop();present.push(true);}catch(e){if(e?.code==='ENOENT')present.push(false);else throw 0;}}
phase='GUARDS';const inspect=${inspectP6MetadataPreflight.toString()};
const result=inspect({runtime:{platform:process.platform,version:process.version,execPath:process.execPath,uid:process.getuid()},manifest:{root,files:${JSON.stringify(files)}},io:fs,hash});
const line='P6_METADATA_PREFLIGHT_R01|'+JSON.stringify({...result,present})+'|DONE';if(Buffer.byteLength(line)+1>512)stop();console.log(line);
}catch{console.log('P6_METADATA_PREFLIGHT_R01|STOP|'+phase+'|DONE');process.exitCode=1;}})();`;
  const command='(if [ -z "${BASH_VERSION-}" ]; then printf "%s\\n" P6_METADATA_PREFLIGHT_R01_STOP_BASH; else exec -c '+node+' --input-type=module -e '+"'"+javascript.replaceAll("'","'\\''")+"'; fi)";
  return Object.freeze({command,commandSha256:createHash('sha256').update(command).digest('hex'),javascript,
    root,names:Object.freeze(names),files:Object.freeze(files.map(row=>Object.freeze(row))),
    readOnly:true,workerLaunches:0,processProbes:0,credentialOperations:0,metadataOperations:0,executionReady:false});
}
