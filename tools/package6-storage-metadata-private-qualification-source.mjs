// SOURCE ONLY: deterministic new qualifier, never executes commands or imports
// the native adapter. Old r01 source, command, evidence and root stay unchanged.
import {createHash} from 'node:crypto';
import {buildP6MetadataSupervisorQualification} from './package6-storage-metadata-supervisor-qualification-source.mjs';
import {P6_PRIVATE_METADATA_RUNTIME,stageP6PrivateMetadataRuntime} from './package6-storage-metadata-private-runtime.mjs';
const digest=b=>createHash('sha256').update(b).digest('hex');
const OLD='/home/jvpanettiere/pal-p6-storage-target-metadata-r01';
const ROOT='/home/jvpanettiere/pal-p6-storage-target-metadata-r02';
const P=P6_PRIVATE_METADATA_RUNTIME;
function replace(text,from,to,count=1){
  if(text.split(from).length!==count+1)throw Error('P6_PRIVATE_SOURCE_DRIFT');
  return text.split(from).join(to);
}
function quote(text){return "'"+text.replaceAll("'","'\\''")+"'";}
export function buildP6PrivateMetadataQualification(sources){
  // Existing builder performs exact source/hash/alias/shape admission first.
  const previous=buildP6MetadataSupervisorQualification(sources);
  const payload=/const files=(\[.*\]);\n/.exec(previous.javascript);
  if(!payload)throw Error('P6_PRIVATE_SOURCE_DRIFT');
  const files=JSON.parse(payload[1]).map(row=>{
    let text=Buffer.from(row.base64,'base64').toString('utf8');
    if(row.path===OLD+'/linux-ports.mjs'){
      text=replace(text,P.source,P.target);
      text=replace(text,OLD,ROOT);
      text=replace(text,"attempt:'r01'","attempt:'r02'");
      // Private executable parent is part of the new exact runtime guard;
      // do not rely on filename/mode/hash alone or weaken the old 022 check.
      const anchor='    const root=fs.lstatSync(ROOT);';
      text=replace(text,anchor,`    const runtimeRoot=fs.lstatSync(${JSON.stringify(P.root)});\n    if(!runtimeRoot.isDirectory()||runtimeRoot.isSymbolicLink()||runtimeRoot.uid!==uid||(runtimeRoot.mode&0o7777)!==0o700||fs.realpathSync(${JSON.stringify(P.root)})!==${JSON.stringify(P.root)})deny();\n${anchor}`);
    }
    const bytes=Buffer.from(text);
    return {path:row.path.replace(OLD,ROOT),bytes:bytes.length,sha256:digest(bytes),base64:bytes.toString('base64')};
  });
  let javascript=replace(previous.javascript,payload[0],'const files='+JSON.stringify(files)+';\n');
  // Generated code outside the embedded payload contains exactly one ROOT and
  // two executable literals (current process identity and executable snapshot).
  javascript=replace(javascript,JSON.stringify(OLD),JSON.stringify(ROOT));
  javascript=replace(javascript,JSON.stringify(P.source),JSON.stringify(P.target),2);
  javascript=replace(javascript,'P6_METADATA_SUPERVISOR_R01','P6_METADATA_PRIVATE_SUPERVISOR_R02',2);
  // Embed ONLY the dependency-free staging contract. It receives explicit
  // native ports in a FUTURE approved command; this builder itself has no fs.
  const preparation=`(async()=>{let phase='HOST';try{
const fs=await import('node:fs'),{createHash}=await import('node:crypto');
const P=${JSON.stringify(P)},fixed=code=>Error(code);
const data=(object,keys)=>{if(!object||Object.getPrototypeOf(object)!==Object.prototype||Reflect.ownKeys(object).length!==keys.length)throw fixed('INPUT');return keys.map(key=>{const d=Object.getOwnPropertyDescriptor(object,key);if(!d||!Object.hasOwn(d,'value'))throw fixed('INPUT');return d.value;});};
if(process.platform!=='linux'||process.version!=='v26.13.0'||process.execPath!==P.source||process.argv.length!==1||Object.keys(process.env).some(k=>!['PWD','SHLVL','_'].includes(k)))throw 0;
const stage=${stageP6PrivateMetadataRuntime.toString()};
const result=stage({runtime:{platform:process.platform,version:process.version,uid:process.getuid()},io:fs,hash:b=>createHash('sha256').update(b).digest('hex')});
console.log('P6_METADATA_PRIVATE_COPY_R01|'+JSON.stringify(result)+'|DONE');
if(result.status!=='COPY_VERIFIED_ONLY')process.exitCode=1;
}catch{console.log('P6_METADATA_PRIVATE_COPY_R01|STOP|'+phase+'|DONE');process.exitCode=1;}})();`;
  const command='(if [ -z "${BASH_VERSION-}" ]; then printf "%s\\n" P6_PRIVATE_STOP_BASH; else (exec -c '+P.source+' --input-type=module -e '+quote(preparation)+') && exec -c '+P.target+' --input-type=module -e '+quote(javascript)+'; fi)';
  if(Buffer.byteLength(command)>65536)throw Error('P6_PRIVATE_COMMAND_CAP');
  return Object.freeze({root:ROOT,runtimeRoot:P.root,preparation,javascript,command,commandSha256:digest(Buffer.from(command)),
    files:Object.freeze(files.map(({base64,...pin})=>Object.freeze(pin))),
    executionReady:false,runtimeAdopted:false,credentialOperations:0,metadataOperations:0,
    missingAcceptance:'Independent review and specific permission for private binary creation/one-use execution and fresh supervisor qualification. Shared bootstrap is observed-only, not an adopted trusted runtime; exact bytes do not attest its loaded image. No actual metadata worker or credential execution authorized.'});
}
