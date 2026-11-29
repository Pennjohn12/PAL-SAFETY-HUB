// In-memory source preparation only. No SDK import, app, archive or activation.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
import {sha} from './package8-legacy-incident-candidate.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
export const HISTORICAL_SOURCE='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-ordinary-history-sdk-r01/offline.stdout';
export const RECONCILIATION_SOURCE_PINS=Object.freeze({
  [HISTORICAL_SOURCE]:'5dd117b6e81ce4329e17afc6f2802e007dcd5c89bf258629f39ff14605e7ec1b',
  'PAL_CONTROL/PACKAGE_8_10_ORDINARY_HISTORY_SOURCE_MANIFEST.json':'b856d799b94c1ef04df2c081786c583077d03dcc02c72e50f85cdf0acd2b3c73',
  'tools/package8-legacy-backend-source.mjs':'71e2ecdde109eb77357433e572f14869fc216abae91dad8e1cd52ab2256066d7',
  'tools/package8-legacy-incident-candidate.mjs':'dfa92a372633b0defda842cb58e4a32ac1881fd2bb3f2763735f16c9dcc9ee4a',
  'functions/linked-field-submission-transaction.js':'ab415c1c7690368019b1d49eb5e717a26833d3d2fd41b576984a4684fb843b08',
  'functions/linked-field-submission-session.js':'1af235a71ff5610a01a51559168b0d7d4a642aaaf6d317c9ce60a164fccdc771',
  'functions/linked-field-callable-transport.js':'f2fe72a67ce3ec4c0f7764471905d2d771b31983119cf5d5356c9e3fdb461d05',
  'functions/linked-field-reconciliation-callable-candidate.js':'52ceaa7660b0a1183748f411b38b9383114abbb1be2cdfeaa085f110a8484c8d'
});
const replacements=Object.keys(RECONCILIATION_SOURCE_PINS).filter(name=>name.startsWith('functions/'));
const fail=()=>{throw Error('RECONCILIATION_SOURCE_DENIED');};
function diskRead(name){
  if(name!==HISTORICAL_SOURCE&&(!/^(?:functions|functions-employee-link|assets|PAL_CONTROL|tools)\/[A-Za-z0-9_./-]+$/.test(name)
    ||path.posix.normalize(name)!==name))return fail();
  const file=name===HISTORICAL_SOURCE?name:path.join(root,name),stat=fs.lstatSync(file);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>1048576)return fail();
  if(name!==HISTORICAL_SOURCE){const rel=path.relative(fs.realpathSync(root),fs.realpathSync(file));
    if(!rel||rel.startsWith('..')||path.isAbsolute(rel))return fail();}
  return fs.readFileSync(file);
}
const replaceOnce=(text,before,after)=>{if(text.split(before).length!==2)return fail();return text.replace(before,after);};
export const PATCHED_DEPENDENCY_PINS=Object.freeze({
  'functions-employee-link/pnpm-workspace.yaml':'f7f8cecd461c9a1150b6dd1e13020daa8b0d786d45e01eb19803d498e29c567d',
  'functions-employee-link/pnpm-lock.yaml':'cbf1501b370898767dc0e7178d7f46f5ecb62a4be96d1dcd3679c1460ec0d7ef'
});
export function buildReconciliationSource(read=diskRead){return buildSource(read,false);}
export function buildPatchedReconciliationSource(read=diskRead){return buildSource(read,true);}
function buildSource(read,patched){
  try{
    const snapshots=new Map();
    const pinned=(name,pin=RECONCILIATION_SOURCE_PINS[name])=>{
      if(typeof pin!=='string')return fail();
      if(!snapshots.has(name)){const bytes=read(name);if(!Buffer.isBuffer(bytes)||bytes.length>1048576||sha(bytes)!==pin)return fail();snapshots.set(name,bytes);}
      if(sha(snapshots.get(name))!==pin)return fail();return snapshots.get(name);
    };
    pinned('tools/package8-legacy-backend-source.mjs');pinned('tools/package8-legacy-incident-candidate.mjs');
    const old=JSON.parse(pinned(HISTORICAL_SOURCE));
    if(pinned(HISTORICAL_SOURCE).length!==371093||Object.keys(old).sort().join(',')!=='files,manifest')return fail();
    const original=JSON.parse(pinned('PAL_CONTROL/PACKAGE_8_10_ORDINARY_HISTORY_SOURCE_MANIFEST.json'));
    if(JSON.stringify(old.manifest)!==JSON.stringify(original)||original.files.length!==50||original.callableNames.length!==13)return fail();
    const files={...old.files},manifest=structuredClone(original);
    if(Object.keys(files).length!==50)return fail();
    for(const row of original.files){
      if(typeof files[row.path]!=='string'||Buffer.byteLength(files[row.path])!==row.bytes||sha(files[row.path])!==row.sha256)return fail();
      // All unchanged CURRENT source/dependencies must still match the prior
      // exact source record; a historical bundle is not permission to ignore drift.
      if(row.sourceSha256&&!replacements.includes(row.source)&&!(patched&&Object.hasOwn(PATCHED_DEPENDENCY_PINS,row.source)))pinned(row.source,row.sourceSha256);
    }
    if(patched)for(const [source,pin] of Object.entries(PATCHED_DEPENDENCY_PINS)){
      const rows=manifest.files.filter(row=>row.source===source);if(rows.length!==1)return fail();
      const row=rows[0],bytes=pinned(source,pin);files[row.path]=bytes.toString('utf8');
      row.bytes=bytes.length;row.sha256=pin;row.sourceSha256=pin;
    }
    for(const source of replacements){
      let text=pinned(source).toString('utf8');
      const name='linked-field/'+source.slice('functions/'.length);
      for(const rewrite of manifest.requireRewrites.filter(row=>row.source===source))text=replaceOnce(text,rewrite.from,rewrite.to);
      files[name]=text;
      const row={path:name,bytes:Buffer.byteLength(text),sha256:sha(text),source,sourceSha256:RECONCILIATION_SOURCE_PINS[source]};
      const index=manifest.files.findIndex(r=>r.path===name);
      if(index<0)manifest.files.push(row);else manifest.files[index]=row;
    }
    let entry=replaceOnce(files[manifest.main],'LOCAL THIRTEEN-ENDPOINT CANDIDATE','LOCAL FOURTEEN-ENDPOINT CANDIDATE');
    entry=replaceOnce(entry,'module.exports = Object.freeze({...base, ...added, ...catalog, ...submission, ...status, ...ordinary});',
      "const {createLinkedFieldReconciliationCallableCandidate}=require('./linked-field/linked-field-reconciliation-callable-candidate');\n"+
      'const reconciliation=createLinkedFieldReconciliationCallableCandidate(options);\n'+
      'module.exports = Object.freeze({...base, ...added, ...catalog, ...submission, ...status, ...ordinary, ...reconciliation});');
    files[manifest.main]=entry;
    const entryRow=manifest.files.find(row=>row.path===manifest.main);entryRow.bytes=Buffer.byteLength(entry);entryRow.sha256=sha(entry);
    const external=new Set(['node:crypto','firebase-admin','firebase-admin/firestore','firebase-admin/auth','firebase-admin/storage',
      'firebase-functions/v2/https','firebase-functions/params']);
    for(const [name,text] of Object.entries(files)){
      if(name.endsWith('.json'))JSON.parse(text);
      if(!name.endsWith('.js'))continue;
      for(const spec of inspectLegacyRequires(text)){
        if(spec.startsWith('.')){
          if(spec.includes('\\')||spec.includes(':'))return fail();
          let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
          if(target.startsWith('../')||target.startsWith('/')||target==='..')return fail();
          if(!path.posix.extname(target))target+='.js';if(!Object.hasOwn(files,target))return fail();
        }else if(!external.has(spec))return fail();
      }
    }
    manifest.files.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
    manifest.callableNames=[...manifest.callableNames,'reconcileLinkedEmployeeFieldSubmissionV1'].sort();manifest.canonicalFiles++;
    manifest.scope='IN_MEMORY_INACTIVE_RECONCILIATION_SOURCE_ONLY_NOT_RUNTIME_OR_DEPLOYMENT';
    if(patched)manifest.scope='IN_MEMORY_INACTIVE_PATCHED_RECONCILIATION_SOURCE_ONLY_NOT_RUNTIME_OR_DEPLOYMENT';
    if(Object.keys(files).length!==51||manifest.files.length!==51||manifest.canonicalFiles!==33||new Set(manifest.callableNames).size!==14)return fail();
    if(!files['.env.pal-safety-hub-staging'].includes('PAL_EMPLOYEE_LINK_ACTIVATION_MODE=disabled'))return fail();
    return Object.freeze({files:Object.freeze(files),manifest:Object.freeze(manifest)});
  }catch{return fail();}
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    if(process.argv.length!==3||!['--emit-reconciliation-source','--emit-patched-reconciliation-source'].includes(process.argv[2]))fail();
    console.log(JSON.stringify(process.argv[2]==='--emit-patched-reconciliation-source'?buildPatchedReconciliationSource():buildReconciliationSource()));
  }catch{console.log('P8_RECONCILIATION_SOURCE_FAIL');process.exitCode=1;}
}
