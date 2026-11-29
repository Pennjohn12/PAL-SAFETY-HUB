// In-memory source closure only; no SDK import/evaluation, artifact or runtime.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {buildPayrollFlowSource} from './package6-payroll-flow-source.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
const ENTRY='functions/sensitive-payroll-review-callable-candidate.js',PIN='f77e8b682d9c00f9a49cca9f5e7c48b381a476eecf8178434e20c67f4ffbcc91';
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const deny=()=>{throw Error('PAYROLL_CALLABLE_SOURCE_DENIED');};
function readEntry(){
  const root=fileURLToPath(new URL('../',import.meta.url)),file=path.join(root,ENTRY),stat=fs.lstatSync(file),relative=path.relative(fs.realpathSync(root),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>262144||!relative||relative.startsWith('..')||path.isAbsolute(relative))return deny();return fs.readFileSync(file);
}
export function buildPayrollReviewCallableSource(read=readEntry){
  const bytes=read();if(!Buffer.isBuffer(bytes)||bytes.length>262144||sha(bytes)!==PIN)return deny();
  const pool={...buildPayrollFlowSource().files,[ENTRY]:bytes.toString('utf8')},files={};
  function visit(name){
    if(Object.hasOwn(files,name))return;if(!Object.hasOwn(pool,name))return deny();files[name]=pool[name];
    if(name.endsWith('.json')){JSON.parse(files[name]);return;}
    for(const spec of inspectLegacyRequires(files[name])){
      if(['node:crypto','crypto','node:util'].includes(spec))continue;
      if(!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));if(target.startsWith('../')||target.startsWith('/'))return deny();
      if(!path.posix.extname(target))target+='.js';visit(target);
    }
  }
  visit(ENTRY);
  const manifest=Object.freeze({entry:ENTRY,factory:'createSensitivePayrollReviewCallableCandidate',routes:Object.freeze(['getSensitivePayrollReviewV1']),state:'INACTIVE_SOURCE_ONLY_NOT_SDK_OR_HTTP_QUALIFIED',files:Object.freeze(Object.keys(files).sort().map(name=>Object.freeze({path:name,bytes:Buffer.byteLength(files[name]),sha256:sha(files[name])})))});
  return Object.freeze({manifest,files:Object.freeze(files)});
}
