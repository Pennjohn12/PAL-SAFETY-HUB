// In-memory provider adapter closure. No SDK resolution/evaluation/app creation.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import vm from 'node:vm';
import {buildUploadFinalizerSource} from './package6-upload-finalizer-source.mjs';
const ENTRY='functions-public-intake/public-upload-finalizer-runtime-candidate.js';
const PIN='d99a78fed8b2ab55c219dd80f4f8163d1a0c8f264ccfa45a1aabbed5c6d4c3e4';
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_UPLOAD_RUNTIME_SOURCE_DRIFT');};
function read(){const root=fileURLToPath(new URL('../',import.meta.url)),file=path.join(root,ENTRY),stat=fs.lstatSync(file),relative=path.relative(fs.realpathSync(root),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>32768||!relative||relative.startsWith('..')||path.isAbsolute(relative))return deny();return fs.readFileSync(file);}
export function buildUploadFinalizerRuntimeSource(reader=read){
  const bytes=reader();if(!Buffer.isBuffer(bytes)||sha(bytes)!==PIN)return deny();
  new vm.Script(bytes.toString('utf8'));const base=buildUploadFinalizerSource(),files={...base.files,[ENTRY]:bytes.toString('utf8')};
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({entry:ENTRY,factory:'createUploadFinalizerRuntimeCandidate',
    state:'INACTIVE_EXPLICIT_APP_SOURCE_NOT_NATIVE_QUEUE_HTTP_OR_STORAGE_QUALIFIED',executionReady:false,
    files:Object.freeze(Object.entries(files).map(([name,value])=>Object.freeze({path:name,bytes:Buffer.byteLength(value),sha256:sha(value)})))})});
}
