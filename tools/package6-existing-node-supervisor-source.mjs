// SOURCE ONLY. Reuse admitted supervisor/adapter policies in a distinct fresh
// Node22 qualification. Never invoke or overwrite either historical r01 root.
import {createHash} from 'node:crypto';
import {buildP6MetadataSupervisorQualification} from './package6-storage-metadata-supervisor-qualification-source.mjs';
import {P6_EXISTING_PRIVATE_NODE as P} from './package6-existing-private-node-check.mjs';
const OLD='/home/jvpanettiere/pal-p6-storage-target-metadata-r01';
const ROOT='/home/jvpanettiere/pal-p6-storage-target-metadata-node22-r01';
const OLD_NODE='/usr/local/nvm/versions/node/v26.13.0/bin/node';
const OLD_SHA='0adde40d1b7dfa57c8bc83cbc319758c3ec6ebba21363bb2fa752ea6b267ad1b';
const hash=b=>createHash('sha256').update(b).digest('hex');
function replace(text,from,to,count=1){if(text.split(from).length!==count+1)throw Error('P6_NODE22_SOURCE_DRIFT');return text.split(from).join(to);}
export function buildP6ExistingNodeSupervisorQualification(sources){
  const original=buildP6MetadataSupervisorQualification(sources);
  const match=/const files=(\[.*\]);\n/.exec(original.javascript);if(!match)throw Error('P6_NODE22_SOURCE_DRIFT');
  const runtimeGuard=`    for(const path of ${JSON.stringify([P.root,P.root+'/tools',P.root+'/tools/node',P.root+'/tools/node/bin'])}){const s=fs.lstatSync(path);if(!s.isDirectory()||s.isSymbolicLink()||s.uid!==uid||(s.mode&0o7777)!==0o700||fs.realpathSync(path)!==path)deny();}\n`;
  const files=JSON.parse(match[1]).map(row=>{
    let text=Buffer.from(row.base64,'base64').toString();
    if(row.path===OLD+'/linux-ports.mjs'){
      for(const [from,to] of [[OLD_NODE,P.node],[OLD_SHA,P.sha256],['bytes:150319296','bytes:'+P.bytes],["v26.13.0",'v22.23.2'],[OLD,ROOT],["attempt:'r01'","attempt:'node22-r01'"]])text=replace(text,from,to);
      text=replace(text,'    const root=fs.lstatSync(ROOT);',runtimeGuard+'    const root=fs.lstatSync(ROOT);');
    }
    const bytes=Buffer.from(text);return {path:row.path.replace(OLD,ROOT),bytes:bytes.length,sha256:hash(bytes),base64:bytes.toString('base64')};
  });
  let javascript=replace(original.javascript,match[0],'const files='+JSON.stringify(files)+';\n');
  for(const [from,to,count]of [[JSON.stringify(OLD),JSON.stringify(ROOT),1],[JSON.stringify(OLD_NODE),JSON.stringify(P.node),2],['v26.13.0','v22.23.2',1],[OLD_SHA,P.sha256,1],['150319296',String(P.bytes),2],['P6_METADATA_SUPERVISOR_R01','P6_METADATA_NODE22_SUPERVISOR_R01',2]])javascript=replace(javascript,from,to,count);
  javascript=replace(javascript,'  let binary=fs.readFileSync(tool);',`  if(a.uid!==BigInt(process.getuid())||(a.mode&0o7777n)!==0o700n)stop();\n  for(const path of ${JSON.stringify([P.root,P.root+'/tools',P.root+'/tools/node',P.root+'/tools/node/bin'])}){const s=fs.lstatSync(path);if(!s.isDirectory()||s.isSymbolicLink()||s.uid!==process.getuid()||(s.mode&0o7777)!==0o700||fs.realpathSync(path)!==path)stop();}\n  let binary=fs.readFileSync(tool);`);
  const command='(if [ -z "${BASH_VERSION-}" ]; then printf "%s\\n" P6_METADATA_NODE22_SUPERVISOR_R01_STOP_BASH; else exec -c '+P.node+' --input-type=module -e '+"'"+javascript.replaceAll("'","'\\''")+"'; fi)";
  if(Buffer.byteLength(command)>65536)throw Error('P6_NODE22_COMMAND_CAP');
  return Object.freeze({root:ROOT,javascript,command,commandBytes:Buffer.byteLength(command),commandSha256:hash(Buffer.from(command)),
    files:Object.freeze(files.map(({base64,...pin})=>Object.freeze(pin))),credentialOperations:0,metadataOperations:0,
    executionReady:false,expectedPrimary:'WORKER_DEADLINE',operatorLimitMs:60000});
}
