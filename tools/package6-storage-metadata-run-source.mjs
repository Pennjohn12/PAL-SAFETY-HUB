// Build SOURCE only. Never executes/imports emitted native code or creates a
// root/marker. A fresh exact execution/credential/cache/API approval is required.
import {createHash} from 'node:crypto';
import {gzipSync} from 'node:zlib';
import {prepareP6StorageMetadataHostSources} from './package6-storage-metadata-host-source.mjs';
import {inspectP6ExistingPrivateNode,P6_EXISTING_PRIVATE_NODE as P} from './package6-existing-private-node-check.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
export function buildP6StorageMetadataRunSource(sources){
  const prepared=prepareP6StorageMetadataHostSources(sources),root=prepared.root;
  const files=[...prepared.files,prepared.nativePorts];
  const admission=Buffer.from(files.find(x=>x.path===root+'/tool-admission.mjs').base64,'base64').toString('utf8');
  if(admission.split('export function ').length!==2)throw Error('P6_METADATA_RUN_SOURCE');
  const javascript=`const fs=await import('node:fs');
const {createHash}=await import('node:crypto');
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const P6_EXISTING_PRIVATE_NODE=${JSON.stringify(P)};
const inspect=${inspectP6ExistingPrivateNode.toString()};
${admission.replace('export function ','function ')}
const root=${JSON.stringify(root)},files=${JSON.stringify(files)};
let phase='HOST',hostCheck='ENTRY_ARGV',owned=false,result,postflight=null,evidence=null,rootId,diagnostic={exitCode:null,stage:'NOT_OBSERVED'};
const stop=()=>{throw 0;};
const same=(a,b,keys)=>{for(const key of keys)if(a[key]!==b[key])stop();};
const rootCheck=()=>{
  const value=fs.lstatSync(root,{bigint:true});
  if(!value.isDirectory()||value.isSymbolicLink()||value.uid!==BigInt(process.getuid())||(value.mode&0o7777n)!==0o700n||fs.realpathSync(root)!==root)stop();
  if(rootId)same(rootId,value,['ino','dev','uid','mode']);return value;
};
const fresh=(path,bytes)=>{
  if(bytes.byteLength>131072)stop();let fd;
  try{fd=fs.openSync(path,'wx',0o600);const s=fs.fstatSync(fd,{bigint:true});if(!s.isFile()||s.uid!==BigInt(process.getuid())||(s.mode&0o7777n)!==0o600n||s.size!==0n||s.nlink!==1n)stop();if(fs.writeSync(fd,bytes,0,bytes.length)!==bytes.length)stop();fs.fsyncSync(fd);}
  finally{if(fd!==undefined)fs.closeSync(fd);}
};
const syncDirectory=(path,expected)=>{let fd;try{fd=fs.openSync(path,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);const s=fs.fstatSync(fd,{bigint:true});if(!s.isDirectory())stop();same(s,expected,['ino','dev','uid','mode']);fs.fsyncSync(fd);}finally{if(fd!==undefined)fs.closeSync(fd);}};
const syncRoot=()=>syncDirectory(root,rootCheck());
const sourceCheck=()=>{
  rootCheck();
  for(const file of files){
    const a=fs.lstatSync(file.path,{bigint:true});
    if(!a.isFile()||a.isSymbolicLink()||a.uid!==BigInt(process.getuid())||(a.mode&0o7777n)!==0o600n||a.size!==BigInt(file.bytes)||fs.realpathSync(file.path)!==file.path)stop();
    const bytes=fs.readFileSync(file.path),b=fs.lstatSync(file.path,{bigint:true});
    same(a,b,['ino','dev','size','uid','mode','mtimeNs','ctimeNs']);
    if(bytes.length!==file.bytes||hash(bytes)!==file.sha256||fs.realpathSync(file.path)!==file.path)stop();
  }
};
try{
  if(process.argv.length!==1)stop();
  hostCheck='ENTRY_ENV';if(Object.keys(process.env).some(key=>!['PWD','SHLVL','_'].includes(key)))stop();
  hostCheck='PRIVATE_NODE';const nodeCheck=inspect({runtime:{platform:process.platform,version:process.version,execPath:process.execPath,uid:process.getuid?.()},io:fs,hash});
  if(nodeCheck.status!=='NODE_SUBSET_VERIFIED_ONLY'){
    const stages=['HOST','DIR0','DIR1','DIR2','DIR3','DIR4','DIR5','STARTED_STAT','STARTED_READ','STARTED_CONTENT','RESULT_STAT','RESULT_READ','RESULT_CONTENT','MANIFEST_STAT','MANIFEST_READ','MANIFEST_CONTENT','NODE_STAT','NODE_READ','NODE_CONTENT','DIR_STABLE'];
    hostCheck=stages.includes(nodeCheck.stage)?'PRIVATE_NODE_'+nodeCheck.stage:'PRIVATE_NODE_UNKNOWN';stop();
  }
  hostCheck='TOOL_ADMISSION';
  try{assertP6StorageMetadataToolAdmission({io:fs,hash,uid:process.getuid()});}catch(error){
    const code=Object.getOwnPropertyDescriptor(error,'stage');
    if(code&&Object.hasOwn(code,'value')&&typeof code.value==='string'&&/^(?:INPUT|CACHE_(?:BEFORE|AFTER)_[01]_(?:STAT|KIND|OWNER|MODE|CANONICAL)|CACHE_STABLE_[01]_(?:INO|DEV|UID|MODE)|VENDOR_(?:OBSERVATION|UNKNOWN|COUNT|VERSION|PIN_[0-6]|DIRECTORIES|GCLOUD_PIN|PYTHON_PIN|SHELL_LINK|SHELL|SHELL_STABLE|READLINK|DIRNAME|SDK_VERSION|PY_MAIN|DIR_STABLE))$/.test(code.value))hostCheck='TOOL_'+code.value;
    stop();
  }
  phase='ROOT';
  for(const path of ['/home','/home/jvpanettiere']){const a=fs.lstatSync(path);if(!a.isDirectory()||a.isSymbolicLink()||(a.mode&0o022)!==0||fs.realpathSync(path)!==path||(path==='/home/jvpanettiere'&&a.uid!==process.getuid()))stop();}
  try{fs.lstatSync(root);stop();}catch(error){if(error?.code!=='ENOENT')throw 0;}
  const home=fs.lstatSync('/home/jvpanettiere',{bigint:true});
  fs.mkdirSync(root,{mode:0o700});owned=true;rootId=rootCheck();
  fresh(root+'/RUN_STARTED',Buffer.from('P6_STORAGE_TARGET_METADATA_WORKER_R01_STARTED_NO_RETRY\\n'));syncRoot();syncDirectory('/home/jvpanettiere',home);
  phase='SOURCE';
  for(const file of files){if(!file.path.startsWith(root+'/')||file.path.slice(root.length+1).includes('/'))stop();const bytes=Buffer.from(file.base64,'base64');if(bytes.length!==file.bytes||hash(bytes)!==file.sha256)stop();fresh(file.path,bytes);}
  sourceCheck();syncRoot();
  phase='RUN';
  const {superviseP6MetadataWorker}=await import(root+'/package6-storage-metadata-supervisor.mjs');
  const {createP6MetadataLinuxPorts}=await import(root+'/linux-ports.mjs');
  const pins=${JSON.stringify(prepared.requiredWorkerPins)}.map(path=>{const row=files.find(file=>file.path===path);return {path,bytes:row.bytes,sha256:row.sha256};});
  const ports=createP6MetadataLinuxPorts({root,files:pins});
  result=await superviseP6MetadataWorker(ports);diagnostic=ports.diagnostic();
  phase='POSTFLIGHT';
  try{sourceCheck();assertP6StorageMetadataToolAdmission({io:fs,hash,uid:process.getuid()});}catch{postflight='POSTFLIGHT';}
}catch{postflight='HOST_'+(phase==='HOST'?hostCheck:phase);}
const pass=result?.status==='OBSERVED'&&result.primary===null&&result.closure===null&&result.processGroupAbsent===true&&postflight===null&&diagnostic.exitCode===0&&diagnostic.stage==='COMPLETE';
let report={status:pass?'OBSERVED_METADATA_ONLY':'STOP',phase,primary:result?.primary??null,closure:result?.closure??null,
  postflight,evidence,diagnostic,processGroupAbsent:result?.processGroupAbsent===true,rootOwned:owned,
  result:pass?result.result:null,runtimeQualified:false,workflowAccepted:false,
  receiptState:'REQUIRES_MATCHING_TERMINAL_NO_EVIDENCE_ERROR'};
if(owned){try{rootCheck();fresh(root+'/result.json',Buffer.from(JSON.stringify(report)+'\\n'));syncRoot();}catch{evidence='RESULT_WRITE';report={...report,status:'STOP',evidence,result:null};}}
const line='P6_STORAGE_TARGET_METADATA_R01|'+JSON.stringify(report)+'|DONE';
if(Buffer.byteLength(line)+1<=32768)console.log(line);else{console.log('P6_STORAGE_TARGET_METADATA_R01|STOP|OUTPUT_CAP|DONE');process.exitCode=1;}
if(!pass||evidence)process.exitCode=1;
`;
  const bytes=Buffer.from(javascript),compressed=gzipSync(bytes);
  if(bytes.length>262144||compressed.length>49152)throw Error('P6_METADATA_RUN_CAP');
  const wrapper=`try{const{gunzipSync}=await import('node:zlib');const{createHash}=await import('node:crypto');const hash=b=>createHash('sha256').update(b).digest('hex');const zipped=Buffer.from(${JSON.stringify(compressed.toString('base64'))},'base64');if(zipped.length!==${compressed.length}||hash(zipped)!==${JSON.stringify(hash(compressed))})throw 0;const code=gunzipSync(zipped,{maxOutputLength:262144});if(code.length!==${bytes.length}||hash(code)!==${JSON.stringify(hash(bytes))})throw 0;await import('data:text/javascript;base64,'+code.toString('base64'));}catch{console.log('P6_STORAGE_TARGET_METADATA_R01|STOP|BOOTSTRAP|DONE');process.exitCode=1;}`;
  const command='(if [ -z "${BASH_VERSION-}" ]; then printf "%s\\n" P6_STORAGE_TARGET_METADATA_R01_STOP_BASH; else exec -c '+P.node+' --input-type=module -e '+"'"+wrapper.replaceAll("'","'\\''")+"'; fi)";
  if(Buffer.byteLength(command)>65536)throw Error('P6_METADATA_RUN_CAP');
  return Object.freeze({root,javascript,wrapper,command,commandBytes:Buffer.byteLength(command),commandSha256:hash(Buffer.from(command)),
    javascriptBytes:bytes.length,javascriptSha256:hash(bytes),compressedBytes:compressed.length,
    files:Object.freeze(files.map(({base64,...pin})=>Object.freeze(pin))),
    operatorLimitMs:90000,executionReady:false,approvalRequired:true,
    scope:'EXACT_THREE_EXISTING_ACCOUNT_COMMANDS_TWO_FIXED_METADATA_GETS_CACHE_REFRESH_POSSIBLE_NOT_APP_DATA'});
}
