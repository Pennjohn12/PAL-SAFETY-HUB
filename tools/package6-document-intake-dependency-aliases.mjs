// Source metadata/ordinary local repair only. Never load an SDK or change a
// permission. Existing aliases and files are never replaced or deleted.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
export const RETAINED_ALIAS_RECEIPT='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04/retained-source.json';
export const RETAINED_ALIAS_SHA256='627b0eb5e754c4298eaaffd1418e83e6aa0f0ce545e2875098099753dded20ee';
export const RETAINED_ALIAS_ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules';
const digest=b=>createHash('sha256').update(b).digest('hex');
const fail=code=>{throw Error('P6_INTAKE_ALIAS_'+code);};
function inventory(){const bytes=fs.readFileSync(RETAINED_ALIAS_RECEIPT);if(digest(bytes)!==RETAINED_ALIAS_SHA256)fail('RECEIPT');
 const r=JSON.parse(bytes);if(r.root!==RETAINED_ALIAS_ROOT||r.links.length!==754)fail('INVENTORY');return r.links;}
export function inspectAliasRows(root,rows,io=fs){
 root=path.resolve(root);const aliases=new Set(),result=[];
 const plainParents=directory=>{for(let p=directory;;p=path.dirname(p)){
  const s=io.lstatSync(p);if(!s.isDirectory()||s.isSymbolicLink()||io.realpathSync(p).toLowerCase()!==p.toLowerCase())fail('PARENT');
  if(path.dirname(p)===p)break;
 }};
 for(const row of rows){
  if(typeof row.path!=='string'||typeof row.target!=='string'||[row.path,row.target].some(s=>s.includes('\\')||s.split('/').some(p=>!p||p==='.'||p==='..')))fail('PATH');
  const alias=path.resolve(root,row.path),target=path.resolve(root,row.target),key=alias.toLowerCase();
  if(!alias.startsWith(root+path.sep)||!target.startsWith(root+path.sep)||alias===target||aliases.has(key))fail('SCOPE');aliases.add(key);
  plainParents(path.dirname(alias));plainParents(target);
  let present=false,valid=false;
  try{const s=io.lstatSync(alias);present=true;valid=s.isSymbolicLink()&&io.realpathSync(alias).toLowerCase()===target.toLowerCase();}
  catch(e){if(e.code!=='ENOENT')throw e;}
  result.push(Object.freeze({path:row.path,target:row.target,alias,targetPath:target,present,valid}));
 }
 for(const a of result)for(const b of result)if(a!==b&&b.alias.toLowerCase().startsWith(a.alias.toLowerCase()+path.sep))fail('ALIAS_ANCESTOR');
 return Object.freeze(result);
}
export function verifyIntakeDependencyAliases(){
 const rows=inspectAliasRows(RETAINED_ALIAS_ROOT,inventory());if(rows.some(r=>!r.present||!r.valid))fail('MISSING_OR_CHANGED');
 return Object.freeze({count:rows.length,receiptSha256:RETAINED_ALIAS_SHA256,root:RETAINED_ALIAS_ROOT,verified:true,sdkLoaded:false});
}
export function restoreIntakeDependencyAliases(){
 const rows=inspectAliasRows(RETAINED_ALIAS_ROOT,inventory());if(rows.some(r=>r.present))fail('RESTORE_REQUIRES_ALL_ABSENT');
 const created=[];
 try{for(const row of rows){
  // symlinkSync is create-new; a racing existing path causes EEXIST. Windows
  // junctions stay within this exact retained root and require no policy change.
  fs.symlinkSync(row.targetPath,row.alias,'junction');created.push(row.path);
 }}catch(error){throw Object.assign(Error('P6_INTAKE_ALIAS_RESTORE_STOPPED'),{created:Object.freeze(created),code:error.code??'UNKNOWN'});}
 return Object.freeze({created:Object.freeze(created),verification:verifyIntakeDependencyAliases(),permissionsChanged:false,overwritten:0,sdkLoaded:false});
}
