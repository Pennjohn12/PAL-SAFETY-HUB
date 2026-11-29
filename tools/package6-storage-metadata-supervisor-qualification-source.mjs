// Source preparation ONLY. Builds a future no-credential qualification command;
// never executes it, creates its root, imports its modules or launches a worker.
import {createHash} from 'node:crypto';
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
export const P6_METADATA_SUPERVISOR_INPUTS=Object.freeze([
  Object.freeze({path:'tools/package6-storage-metadata-supervisor.mjs',bytes:8151,sha256:'13f7bd44fac06202b4bb5ebae5cc135a18444f3b2584b2eab00f805dbf511973',target:'supervisor.mjs'}),
  Object.freeze({path:'tools/package6-storage-metadata-linux-ports.mjs',bytes:8401,sha256:'40b65c4e0b71e44be706044d2a81b239262b267e36b83e968d5d7c5150a5f115',target:'linux-ports.mjs'}),
  Object.freeze({path:'tools/package6-storage-target-metadata.mjs',bytes:6726,sha256:'4bf761c0b0dd551700fdcb993e3fc066a8491b3ac8402a44ac5774125aeb5f89',target:'collector.mjs'}),
  Object.freeze({path:'tools/package6-storage-metadata-worker-contract.mjs',bytes:3865,sha256:'b641127e344381a29acb961f2505491e79bd45c7e9d8bab1d6f416064a152146',target:'worker-contract.mjs'})
]);
const ROOT='/home/jvpanettiere/pal-p6-storage-target-metadata-r01';
const NODE='/usr/local/nvm/versions/node/v26.13.0/bin/node';
const NODE_SHA='0adde40d1b7dfa57c8bc83cbc319758c3ec6ebba21363bb2fa752ea6b267ad1b';
const WORKER=`// SYNTHETIC supervisor qualifier ONLY. No session command or collector call.
import {P6_METADATA_SESSION_COMMANDS} from './worker-contract.mjs';
if(Object.keys(P6_METADATA_SESSION_COMMANDS).length!==3)throw Error('FIXTURE');
globalThis.fetch=()=>{throw Error('NO_NETWORK');};
const projected={project:'pal-safety-hub-staging',projectNumber:'123',metadataReads:2,buckets:[],incomplete:false,targetSelected:false,writeAuthorized:false,cleanupAuthorized:false,deadlineEnforced:false,cancellationBounded:false,independentClosureVerified:false,executionReady:false,scope:'PROJECT_AND_BUCKET_METADATA_ONLY_NOT_CONTENTS_IAM_GRANTS_OR_WORKFLOW_ACCEPTANCE'};
setTimeout(()=>{console.log(JSON.stringify(projected));},250);
setInterval(()=>{},1000); // deliberately stay live: parent MUST deny success and stop us
`;
export function buildP6MetadataSupervisorQualification(sources){
  if(!sources||Object.getPrototypeOf(sources)!==Object.prototype||Reflect.ownKeys(sources).length!==P6_METADATA_SUPERVISOR_INPUTS.length)throw Error('P6_QUAL_SOURCE');
  const files=[];
  for(const pin of P6_METADATA_SUPERVISOR_INPUTS){
    const descriptor=Object.getOwnPropertyDescriptor(sources,pin.path);
    if(!descriptor||!Object.hasOwn(descriptor,'value')||!Buffer.isBuffer(descriptor.value))throw Error('P6_QUAL_SOURCE');
    let bytes=Buffer.from(descriptor.value);
    if(bytes.length!==pin.bytes||digest(bytes)!==pin.sha256)throw Error('P6_QUAL_SOURCE');
    if(pin.target==='worker-contract.mjs'){
      const text=bytes.toString('utf8'),from="from './package6-storage-target-metadata.mjs'";
      if(text.split(from).length!==2)throw Error('P6_QUAL_SOURCE');
      bytes=Buffer.from(text.replace(from,"from './collector.mjs'"));
    }
    files.push({path:ROOT+'/'+pin.target,bytes:bytes.length,sha256:digest(bytes),base64:bytes.toString('base64')});
  }
  const worker=Buffer.from(WORKER);files.push({path:ROOT+'/worker.mjs',bytes:worker.length,sha256:digest(worker),base64:worker.toString('base64')});
  const payload=JSON.stringify(files);
  const javascript=`(async()=>{
let phase='HOST',owned=false,result;let fs,root=${JSON.stringify(ROOT)};
try{
  fs=await import('node:fs');const {createHash}=await import('node:crypto');
  const hash=b=>createHash('sha256').update(b).digest('hex');
  const stop=()=>{throw Error('DENIED');};
  if(process.platform!=='linux'||process.version!=='v26.13.0'||process.execPath!==${JSON.stringify(NODE)}||process.argv.length!==1||typeof process.getuid!=='function'||process.getuid()===0)stop();
  if(Object.keys(process.env).some(k=>!['PWD','SHLVL','_'].includes(k)))stop();
  const tool=${JSON.stringify(NODE)};const a=fs.lstatSync(tool,{bigint:true});
  if(!a.isFile()||a.isSymbolicLink()||a.size!==150319296n||fs.realpathSync(tool)!==tool)stop();
  let binary=fs.readFileSync(tool);const b=fs.lstatSync(tool,{bigint:true});
  if(binary.byteLength!==150319296||a.ino!==b.ino||a.dev!==b.dev||a.mtimeNs!==b.mtimeNs||a.size!==b.size||hash(binary)!==${JSON.stringify(NODE_SHA)})stop();
  binary=null;
  phase='ROOT';
  for(const dir of ['/home','/home/jvpanettiere']){const s=fs.lstatSync(dir);if(!s.isDirectory()||s.isSymbolicLink()||(s.mode&0o022)!==0)stop();}
  if(fs.lstatSync('/home/jvpanettiere').uid!==process.getuid()||fs.existsSync(root))stop();
  fs.mkdirSync(root,{mode:0o700});owned=true;
  const r=fs.lstatSync(root);if(!r.isDirectory()||r.isSymbolicLink()||r.uid!==process.getuid()||(r.mode&0o777)!==0o700)stop();
  const fresh=(path,bytes)=>{let fd;try{fd=fs.openSync(path,'wx',0o600);if(fs.writeSync(fd,bytes,0,bytes.length)!==bytes.length)stop();fs.fsyncSync(fd);}finally{if(fd!==undefined)fs.closeSync(fd);}};
  phase='SOURCE';const files=${payload};
  for(const file of files){const bytes=Buffer.from(file.base64,'base64');if(bytes.length!==file.bytes||hash(bytes)!==file.sha256)stop();fresh(file.path,bytes);}
  const check=()=>{for(const file of files){const s=fs.lstatSync(file.path);if(!s.isFile()||s.isSymbolicLink()||s.uid!==process.getuid()||(s.mode&0o077)!==0||s.size!==file.bytes||hash(fs.readFileSync(file.path))!==file.sha256)stop();}};
  check();let directory=fs.openSync(root,'r');try{fs.fsyncSync(directory);}finally{fs.closeSync(directory);}
  phase='RUN';const {superviseP6MetadataWorker}=await import(root+'/supervisor.mjs');
  const {createP6MetadataLinuxPorts}=await import(root+'/linux-ports.mjs');
  const pins=['worker.mjs','collector.mjs','worker-contract.mjs'].map(name=>{const f=files.find(row=>row.path===root+'/'+name);return {path:f.path,bytes:f.bytes,sha256:f.sha256};});
  result=await superviseP6MetadataWorker(createP6MetadataLinuxPorts({root,files:pins}));
  phase='POSTFLIGHT';check();
  if(result.status!=='FAILED'||result.primary!=='WORKER_DEADLINE'||result.closure!==null||result.processGroupAbsent!==true||result.result!==null)stop();
  phase='RECEIPT';const path=root+'/supervisor-receipt.json',s=fs.lstatSync(path);
  if(!s.isFile()||s.isSymbolicLink()||s.uid!==process.getuid()||s.size>4096||(s.mode&0o077)!==0)stop();
  const receipt=JSON.parse(fs.readFileSync(path,'utf8'));if(receipt.primary!=='WORKER_DEADLINE'||receipt.closure!==null||receipt.processGroupAbsent!==true||!Number.isSafeInteger(receipt.workerPid)||receipt.runtimeAdopted!==false||receipt.workflowAccepted!==false||JSON.stringify(receipt.sourcePins)!==JSON.stringify(pins))stop();
  fresh(root+'/qualification.json',Buffer.from(JSON.stringify({version:1,status:'PASS_SUPERVISOR_ONLY',expectedPrimary:'WORKER_DEADLINE',workerPid:receipt.workerPid,processGroupAbsent:true,noCredentials:true,noMetadataReads:true,runtimeAdopted:false,workflowAccepted:false})+'\\n'));
  directory=fs.openSync(root,'r');try{fs.fsyncSync(directory);}finally{fs.closeSync(directory);}
  console.log('P6_METADATA_SUPERVISOR_R01|PASS_SUPERVISOR_ONLY|DONE');
}catch{
  const safe=v=>typeof v==='string'&&/^[A-Z_]{1,64}$/.test(v)?v:'NONE';
  console.log('P6_METADATA_SUPERVISOR_R01|STOP|'+phase+'|'+(owned?'ROOT_PRESERVED':'NO_OWNED_ROOT')+'|PRIMARY='+safe(result?.primary)+'|CLOSURE='+safe(result?.closure)+'|DONE');process.exitCode=1;
}})();`;
  // Bash exec -c is a builtin: no external env tool or inherited Node hooks.
  // Subshell keeps user's terminal alive. This is SOURCE, not execution consent.
  const command='(if [ -z "${BASH_VERSION-}" ]; then printf "%s\\n" P6_METADATA_SUPERVISOR_R01_STOP_BASH; else exec -c '+NODE+' --input-type=module -e '+"'"+javascript.replaceAll("'","'\\''")+"'; fi)";
  if(Buffer.byteLength(command)>65536)throw Error('P6_QUAL_COMMAND_CAP');
  return Object.freeze({root:ROOT,command,commandSha256:digest(Buffer.from(command)),javascript,
    files:Object.freeze(files.map(({base64,...pin})=>Object.freeze(pin))),
    credentialOperations:0,metadataOperations:0,workerExpected:'WORKER_DEADLINE',
    operatorLimitMs:60000,executionReady:false});
}
