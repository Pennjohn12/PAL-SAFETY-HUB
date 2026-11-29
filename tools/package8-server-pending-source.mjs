// IN-MEMORY inactive54-file/17-route extension. No SDK/app, disk archive,
// configured entry/rules adoption, activation or change to qualified51 bytes.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {buildPatchedReconciliationSource,RECONCILIATION_SOURCE_PINS} from './package8-reconciliation-source.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
import {sha} from './package8-legacy-incident-candidate.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
export const PENDING_ROUTES=Object.freeze(['prepareLinkedFieldPendingV1','getLinkedFieldPendingV1','listLinkedFieldPendingV1']);
export const PENDING_SOURCE_PINS=Object.freeze({
  'tools/package8-reconciliation-source.mjs':'5eef325c782312c19f2542b5201bd3f1e4bb5880c418c5a4261a168261d0da36',
  'PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_PATCHED_SOURCE_MANIFEST.json':'a9715778a73d61557ae1b43cbfc670f5b5a195d7d5976c40d3d091f421b99417',
  'functions/linked-field-pending-transaction.js':'300fe0dc68bcc5ced8c86a54972b0041ef91f0c01072a66c139bac93ead26662',
  'functions/linked-field-pending-session.js':'989f3fa04df8016349a3fc1f6b5368aa3c376c2671679975ee6c9045c1440f9e',
  'functions/linked-field-pending-callable-candidate.js':'a9ba538bb6f80d0a753e643709cf949e3d103017b7d20dc109a3ef2ee0d04f2a'
});
const fail=()=>{throw Error('SERVER_PENDING_SOURCE_DENIED');};
function readFile(name){
  if(!Object.hasOwn(PENDING_SOURCE_PINS,name))return fail();const p=path.join(root,name),s=fs.lstatSync(p),rel=path.relative(fs.realpathSync(root),fs.realpathSync(p));
  if(!s.isFile()||s.isSymbolicLink()||s.size>1048576||!rel||rel.startsWith('..')||path.isAbsolute(rel))return fail();return fs.readFileSync(p);
}
const once=(s,a,b)=>{if(s.split(a).length!==2)return fail();return s.replace(a,()=>b);};
export function buildServerPendingSource(read=readFile){
  try{
    const pinned=name=>{const b=read(name);if(!Buffer.isBuffer(b)||sha(b)!==PENDING_SOURCE_PINS[name])return fail();return b;};
    pinned('tools/package8-reconciliation-source.mjs');const prior=JSON.parse(pinned('PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_PATCHED_SOURCE_MANIFEST.json'));
    const base=buildPatchedReconciliationSource();
    // Preserve the historical qualification manifest. Only the reviewed session
    // activation fix is a source successor; it inherits NO runtime pass.
    const source='functions/linked-field-submission-session.js',old=prior.files.find(r=>r.source===source),current=base.manifest.files.find(r=>r.source===source);
    if(!old||!current||old.sourceSha256!=='c4b57c344b16acdd930b73e20dcb92e2cffeb8c5a5226153f089020cfcb1482e'
      ||current.sourceSha256!==RECONCILIATION_SOURCE_PINS[source]||current.path!==old.path
      ||Buffer.byteLength(base.files[current.path])!==current.bytes||sha(base.files[current.path])!==current.sha256)return fail();
    const comparable=structuredClone(base.manifest);comparable.files=comparable.files.map(r=>r.source===source?old:r);
    if(JSON.stringify(comparable)!==JSON.stringify(prior)||prior.files.length!==51)return fail();
    const files={...base.files},manifest=structuredClone(base.manifest);
    for(const source of Object.keys(PENDING_SOURCE_PINS).filter(n=>n.startsWith('functions/'))){
      const raw=pinned(source);let text=raw.toString('utf8');
      for(const module of ['activation-mode','callable-error']){
        const from="require('../functions-employee-link/"+module+"')",to="require('../"+module+"')";
        if(text.includes(from)){text=once(text,from,to);manifest.requireRewrites.push({source,from,to});}
      }
      const name='linked-field/'+source.slice('functions/'.length);if(Object.hasOwn(files,name))return fail();files[name]=text;
      manifest.files.push({path:name,bytes:Buffer.byteLength(text),sha256:sha(text),source,sourceSha256:sha(raw)});
    }
    let entry=once(files[manifest.main],'LOCAL FOURTEEN-ENDPOINT CANDIDATE','LOCAL SEVENTEEN-ENDPOINT CANDIDATE');
    entry=once(entry,'module.exports = Object.freeze({...base, ...added, ...catalog, ...submission, ...status, ...ordinary, ...reconciliation});',
      "const {createLinkedFieldPendingCallableCandidate}=require('./linked-field/linked-field-pending-callable-candidate');\n"+
      'const pending=createLinkedFieldPendingCallableCandidate(options);\n'+
      'module.exports = Object.freeze({...base, ...added, ...catalog, ...submission, ...status, ...ordinary, ...reconciliation, ...pending});');
    files[manifest.main]=entry;const main=manifest.files.find(r=>r.path===manifest.main);main.bytes=Buffer.byteLength(entry);main.sha256=sha(entry);
    const external=new Set(['node:crypto','firebase-admin','firebase-admin/firestore','firebase-admin/auth','firebase-admin/storage','firebase-functions/v2/https','firebase-functions/params']);
    for(const [name,text] of Object.entries(files)){
      if(name.endsWith('.json'))JSON.parse(text);if(!name.endsWith('.js'))continue;
      for(const spec of inspectLegacyRequires(text)){
        if(spec.startsWith('.')){
          if(spec.includes('\\')||spec.includes(':'))return fail();let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
          if(target==='..'||target.startsWith('../')||target.startsWith('/'))return fail();if(!path.posix.extname(target))target+='.js';if(!Object.hasOwn(files,target))return fail();
        }else if(!external.has(spec))return fail();
      }
    }
    manifest.files.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);manifest.callableNames=[...prior.callableNames,...PENDING_ROUTES].sort();manifest.canonicalFiles+=3;
    manifest.scope='IN_MEMORY_INACTIVE_SERVER_PENDING_SOURCE_ONLY_NOT_RUNTIME_OR_DEPLOYMENT';
    if(Object.keys(files).length!==54||manifest.files.length!==54||manifest.canonicalFiles!==36||new Set(manifest.callableNames).size!==17||
      !files['.env.pal-safety-hub-staging'].includes('PAL_EMPLOYEE_LINK_ACTIVATION_MODE=disabled'))return fail();
    return Object.freeze({files:Object.freeze(files),manifest:Object.freeze(manifest)});
  }catch{return fail();}
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{if(process.argv.length!==3||process.argv[2]!=='--emit-server-pending-source')fail();console.log(JSON.stringify(buildServerPendingSource()));}
  catch{console.log('P8_SERVER_PENDING_SOURCE_FAIL');process.exitCode=1;}
}
