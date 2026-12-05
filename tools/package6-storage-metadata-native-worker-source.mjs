// Native entry SOURCE only. Building/reading this string performs no native
// import/evaluation, worker launch, SDK/config/credential read or request.
import {createHash} from 'node:crypto';
import {inspectP6ExistingPrivateNode,P6_EXISTING_PRIVATE_NODE} from './package6-existing-private-node-check.mjs';
const ROOT='/home/jvpanettiere/pal-p6-storage-target-metadata-worker-r01';
export const P6_METADATA_WORKER_FAILURE_STAGES=Object.freeze({
  ENTRY_INPUT:41,NODE_SUBSET:42,TOOLS_INITIAL:43,TOOLS_BEFORE_ACCOUNT:44,SDK_ACCOUNT:45,
  TOOLS_BEFORE_PROJECT:46,SDK_PROJECT:47,TOOLS_BEFORE_TOKEN:48,SDK_TOKEN:49,
  HTTP_PROJECT:50,HTTP_BUCKETS:51,OUTPUT_TOOLS:52,OUTPUT:53
});
export function buildP6StorageMetadataNativeWorkerSource(){
  const javascript=`import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {createP6StorageMetadataCommandWorker} from './package6-storage-metadata-command-worker.mjs';
import {assertP6StorageMetadataToolAdmission} from './tool-admission.mjs';
const P6_EXISTING_PRIVATE_NODE=${JSON.stringify(P6_EXISTING_PRIVATE_NODE)};
const inspect=${inspectP6ExistingPrivateNode.toString()};
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const stages=${JSON.stringify(P6_METADATA_WORKER_FAILURE_STAGES)};let stage='ENTRY_INPUT';
try{
  if(process.argv.length!==3||process.argv[2]!=='--approved-p6-storage-target-metadata'||process.cwd()!==${JSON.stringify(ROOT)})throw 0;
  const keys=Object.keys(process.env);
  if(keys.length!==3||process.env.HOME!=='/home/jvpanettiere'||process.env.PATH!=='/usr/bin:/bin'||process.env.LANG!=='C.UTF-8')throw 0;
  stage='NODE_SUBSET';if(inspect({runtime:{platform:process.platform,version:process.version,execPath:process.execPath,uid:process.getuid?.()},io:fs,hash}).status!=='NODE_SUBSET_VERIFIED_ONLY')throw 0;
  const guard=()=>assertP6StorageMetadataToolAdmission({io:fs,hash,uid:process.getuid()});stage='TOOLS_INITIAL';guard();
  const controller=new AbortController();
  let command=0,request=0;
  const start=createP6StorageMetadataCommandWorker({signal:controller.signal,
    spawn:(...args)=>{const name=['ACCOUNT','PROJECT','TOKEN'][command++];stage='TOOLS_BEFORE_'+name;guard();stage='SDK_'+name;return spawn(...args);},
    fetch:(...args)=>{stage=request++===0?'HTTP_PROJECT':'HTTP_BUCKETS';return fetch(...args);},
    write:bytes=>{stage='OUTPUT_TOOLS';guard();stage='OUTPUT';return fs.writeSync(1,bytes,0,bytes.length);}
  });
  await start();
}catch{process.exitCode=stages[stage]??54;}
// Parent owns45s deadline/entire non-detached descendant group/stream closure.
// No raw provider error, stdout token or stderr is logged by this entry.
`;
  const bytes=Buffer.from(javascript);
  return Object.freeze({name:'worker.mjs',bytes:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex'),
    base64:bytes.toString('base64'),executionReady:false});
}
