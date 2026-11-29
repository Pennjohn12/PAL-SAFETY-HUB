// Additional inactive runtime closure; original callable/native evidence is
// unchanged. This builder does not import SDKs or create an app/artifact.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {buildPayrollReviewCallableSource} from './package6-payroll-review-callable-source.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
const ENTRY='functions/sensitive-payroll-review-runtime-candidate.js';
const PIN='b2d48a5ae568da28dc943fd93855b9c197d900b0dc4da05434eb80a20ffd2c46';
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('PAYROLL_RUNTIME_SOURCE_DENIED');};
function read(){
  const root=fileURLToPath(new URL('../',import.meta.url)),file=path.join(root,ENTRY),stat=fs.lstatSync(file);
  const relative=path.relative(fs.realpathSync(root),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>32768||!relative||relative.startsWith('..')||path.isAbsolute(relative))return deny();
  return fs.readFileSync(file);
}
export function buildPayrollReviewRuntimeSource(reader=read){
  const bytes=reader();if(!Buffer.isBuffer(bytes)||sha(bytes)!==PIN)return deny();
  const previous=buildPayrollReviewCallableSource(),pool={...previous.files,[ENTRY]:bytes.toString('utf8')},files={};
  function visit(name){
    if(Object.hasOwn(files,name))return;if(!Object.hasOwn(pool,name))return deny();files[name]=pool[name];
    if(name.endsWith('.json')){JSON.parse(files[name]);return;}
    for(const spec of inspectLegacyRequires(files[name])){
      if(['crypto','node:crypto','node:util'].includes(spec))continue;
      if(!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(target.startsWith('../')||target.startsWith('/'))return deny();if(!path.posix.extname(target))target+='.js';visit(target);
    }
  }
  visit(ENTRY);
  return Object.freeze({manifest:Object.freeze({entry:ENTRY,factory:'createSensitivePayrollReviewRuntimeCandidate',routes:previous.manifest.routes,
    state:'INACTIVE_RUNTIME_SOURCE_ONLY_NOT_NATIVE_QUALIFIED',files:Object.freeze(Object.keys(files).sort().map(name=>Object.freeze({path:name,bytes:Buffer.byteLength(files[name]),sha256:sha(files[name])})))}),files:Object.freeze(files)});
}
