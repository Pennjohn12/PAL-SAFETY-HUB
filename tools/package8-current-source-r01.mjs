// A NEW source-only successor. Never reconstructs a historical stdout receipt.
// Built-ins only: no SDK import, app initialization, network or runtime execution.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../',import.meta.url));
export const sha=value=>createHash('sha256').update(value).digest('hex');
const fail=()=>{throw Error('P8_CURRENT_SOURCE_R01_DENIED');};
export const HISTORICAL_MANIFEST='PAL_CONTROL/PACKAGE_8_10_DAILY_COMPLETION_SOURCE_MANIFEST.json';
export const TEMPLATE_PINS=Object.freeze({
  [HISTORICAL_MANIFEST]:'c6774e7f76369c1cc9b4da6828c4a653bfa3c72ed0dbdcb4d1e3d32ff5534452',
  'tools/package8-linked-field-candidate-source.py':'566770c67a0096e4845bf98483b4c0e1885124aed5fbb7dc7c23360c6333445b',
  'tools/package8-ordinary-history-source.py':'f73ef70c4cbb6e6d32b0f78a9118488939bbbf72cd2b39ffc473d4004034fb56',
  'tools/package8-daily-safety-revision-source.mjs':'addf80f17e8e7d07f69417c15ba5ad0c64ee5e46df0319f6b2408ef2bce9284c',
  'tools/package8-daily-completion-source.mjs':'e0ba16ad1ab8d744279577a13a4850abb72b321e0d68a772a4999a74ae6b1058'
});
export const DELTA=Object.freeze({source:'functions/linked-field-history-catalog.js',
  path:'linked-field/linked-field-history-catalog.js',
  before:'7bb4cfe25c3eef0fb0e6782205764b3375d8b19f648d15dd3c84a054b9a57864',
  after:'b8d63339dcc75d22021273c7285bdd17482368b848b352d803628413d8586e71'});
const generated=new Set(['generated-candidate-entry','GENERATED_FIXED_CLASSIFIER_FACTORY',
  'GENERATED_PINNED_SIGNATURE_V2','GENERATED_FIXED_COMPLETION_FACTORY']);
function relative(name){
  if(typeof name!=='string'||! /^(?:functions|functions-employee-link|assets\/js|tools|PAL_CONTROL)\/[A-Za-z0-9_.-]+$/.test(name)
    ||path.posix.normalize(name)!==name||name.split('/').some(s=>s==='.'||s==='..'))return fail();return name;
}
export function readCurrentSourceInput(name){
  relative(name);const target=path.join(root,name),base=fs.realpathSync(root);
  // Reject symlinks/junctions at every descendant; the workspace itself may be
  // under OneDrive. Real-path containment is independently required.
  let part=root;for(const segment of name.split('/')){part=path.join(part,segment);if(fs.lstatSync(part).isSymbolicLink())return fail();}
  const stat=fs.lstatSync(target),rel=path.relative(base,fs.realpathSync(target));
  if(!stat.isFile()||stat.size>1048576||!rel||rel.startsWith('..')||path.isAbsolute(rel))return fail();
  return fs.readFileSync(target);
}
const once=(s,a,b)=>{if(typeof s!=='string'||s.split(a).length!==2)return fail();return s.replace(a,()=>b);};
function extract(s,pattern){const matches=[...s.matchAll(pattern)];if(matches.length!==1)return fail();return matches[0][1].replace(/\r\n/g,'\n');}
function generatedFiles(text,canonical){
  // Extract literal templates as DATA; do not execute/import historical builders.
  let entry=extract(text['tools/package8-linked-field-candidate-source.py'],/^ENTRY = b"""([\s\S]*?)"""/gm);
  entry=once(entry,'LOCAL TEN-ENDPOINT CANDIDATE','LOCAL SEVENTEEN-ENDPOINT CANDIDATE');
  entry=once(entry,"const base = require('./index');","const base = require('./index');\nconst {createIncidentReviewerStatusCallableCandidate} = require('./linked-field/incident-reviewer-status-callable-candidate');");
  entry=once(entry,'const {defineString} =','const {defineString,defineSecret} =');
  const ordinary=extract(text['tools/package8-ordinary-history-source.py'],/^    new = b"""([\s\S]*?)"""/gm);
  let ending='const status = createIncidentReviewerStatusCallableCandidate(options);\n'+ordinary;
  ending=once(ending,'module.exports = Object.freeze({...base, ...added, ...catalog, ...submission, ...status, ...ordinary});',
    "const {createLinkedFieldReconciliationCallableCandidate}=require('./linked-field/linked-field-reconciliation-callable-candidate');\n"+
    'const reconciliation=createLinkedFieldReconciliationCallableCandidate(options);\n'+
    "const {createLinkedFieldPendingCallableCandidate}=require('./linked-field/linked-field-pending-callable-candidate');\n"+
    'const pending=createLinkedFieldPendingCallableCandidate(options);\n'+
    'module.exports = Object.freeze({...base, ...added, ...catalog, ...submission, ...status, ...ordinary, ...reconciliation, ...pending});');
  entry=once(entry,'module.exports = Object.freeze({...base, ...added, ...catalog, ...submission});',ending);
  let v2=canonical['functions/daily-safety-revision-signature-service.js'];
  v2=once(v2,"VERSION='daily-safety-revision-signature-v1'","VERSION='daily-safety-revision-signature-v2'");
  v2=once(v2,'operation:{...common,result},','operation:{...common,request:r,result},');
  v2=once(v2,"require('../functions-employee-link/activation-mode')","require('../activation-mode')");
  return {
    'linked-field-candidate.js':entry,
    'daily-safety-revision-inactive.js':extract(text['tools/package8-daily-safety-revision-source.mjs'],/    const entry=`([\s\S]*?)`;/g),
    'daily-safety-completion-inactive.js':extract(text['tools/package8-daily-completion-source.mjs'],/  const factory=`([\s\S]*?)`;/g),
    'linked-field/daily-safety-revision-signature-v2-service.js':v2
  };
}
const external=new Set(['node:crypto','firebase-admin','firebase-admin/firestore','firebase-admin/auth',
  'firebase-admin/storage','firebase-functions/v2/https','firebase-functions/params']);
export function validateCurrentSourceClosure(files){
  for(const [name,body]of Object.entries(files)){
    if(!/^[-A-Za-z0-9_.]+(?:\/[-A-Za-z0-9_.]+)*$/.test(name)||path.posix.normalize(name)!==name
      ||name.split('/').some(s=>s==='.'||s==='..')||typeof body!=='string')return fail();
    if(name.endsWith('.json'))JSON.parse(body);if(!name.endsWith('.js'))continue;
    if(/\brequire\s*\.|\bimport\s*\(/.test(body))return fail();
    const calls=[...body.matchAll(/\brequire\s*\(\s*(['"])([^'"\r\n]+)\1\s*\)/g)];
    if(calls.length!==[...body.matchAll(/\brequire\s*\(/g)].length)return fail();
    for(const [, ,spec]of calls){
      if(!spec.startsWith('.')){if(!external.has(spec))return fail();continue;}
      if(spec.includes('\\')||spec.includes(':'))return fail();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(target==='..'||target.startsWith('../')||target.startsWith('/'))return fail();
      if(!path.posix.extname(target))target+='.js';if(!Object.hasOwn(files,target))return fail();
    }
  }
  return true;
}
export function buildCurrentSourceR01(read=readCurrentSourceInput){try{
  const inputs=[],snapshots=new Map();
  const pinned=(name,pin)=>{
    relative(name);if(!/^[a-f0-9]{64}$/.test(pin))return fail();
    if(!snapshots.has(name)){
      const b=read(name);if(!Buffer.isBuffer(b)||b.length>1048576||sha(b)!==pin)return fail();
      const s=b.toString('utf8');if(!Buffer.from(s,'utf8').equals(b))return fail();snapshots.set(name,s);
      inputs.push({path:name,bytes:b.length,sha256:pin});
    }
    if(sha(snapshots.get(name))!==pin)return fail();return snapshots.get(name);
  };
  const templates=Object.fromEntries(Object.entries(TEMPLATE_PINS).map(([n,p])=>[n,pinned(n,p)]));
  const historical=JSON.parse(templates[HISTORICAL_MANIFEST]);
  if(historical.files.length!==69||historical.callableNames.length!==17||new Set(historical.callableNames).size!==17)return fail();
  const canonical={};
  for(const row of historical.files){
    if(generated.has(row.source))continue;
    const pin=row.source===DELTA.source?DELTA.after:row.sourceSha256;
    if(row.source===DELTA.source&&(row.sourceSha256!==DELTA.before||row.path!==DELTA.path))return fail();
    canonical[row.source]=pinned(row.source,pin);
  }
  const files=generatedFiles(templates,canonical),manifest=structuredClone(historical);
  let unchanged=0,changed=0;
  for(const row of manifest.files){
    let body=files[row.path];
    if(!generated.has(row.source)){
      body=canonical[row.source];
      if(row.path==='package.json'){const pkg=JSON.parse(body);pkg.main=historical.main;body=JSON.stringify(pkg,null,2)+'\n';}
      else if(row.source==='assets/js/legacy-field-form-boundary.js'){
        body=body.replace(/\r\n/g,'\n');body=once(body,'export const LEGACY_INCIDENT_UNAVAILABLE','const LEGACY_INCIDENT_UNAVAILABLE');
        body=once(body,'export function canUseLegacyFieldForm','function canUseLegacyFieldForm');
        body="'use strict';\n"+body+'\nmodule.exports=Object.freeze({canUseLegacyFieldForm});\n';
      }else for(const rewrite of historical.requireRewrites.filter(r=>r.source===row.source))body=once(body,rewrite.from,rewrite.to);
    }
    if(typeof body!=='string')return fail();files[row.path]=body;
    if(row.path===DELTA.path){
      if(sha(body)===row.sha256)return fail();changed++;row.bytes=Buffer.byteLength(body);row.sha256=sha(body);row.sourceSha256=DELTA.after;
    }else{if(Buffer.byteLength(body)!==row.bytes||sha(body)!==row.sha256)return fail();unchanged++;}
  }
  if(changed!==1||unchanged!==68||Object.keys(files).length!==69||Object.keys(canonical).length!==65)return fail();
  if(!files['.env.pal-safety-hub-staging'].includes('PAL_EMPLOYEE_LINK_ACTIVATION_MODE=disabled'))return fail();
  validateCurrentSourceClosure(files);
  manifest.scope='CURRENT_SOURCE_R01_INACTIVE_NEW_VERSION_NO_INHERITED_RUNTIME_CREDIT';
  manifest.qualification='Source-only current successor. 68 output hashes preserved; reviewed catalog activation-loss correction only. No SDK/native/browser/Auth/HTTP/client-rules/deployment acceptance inherited.';
  const sourceVersion=sha(JSON.stringify(manifest));
  return {format:'pal-package8-current-source-r01',sourceVersion,files,manifest,
    provenance:{historicalManifest:TEMPLATE_PINS[HISTORICAL_MANIFEST],unchangedOutputs:unchanged,changedOutputs:changed,
      allowedDelta:DELTA,inputs:inputs.sort((a,b)=>a.path.localeCompare(b.path,'en')),
      historicalStdoutRead:false,historicalEvidenceReconstructed:false},
    acceptance:{sourcePrepared:true,sdkExecuted:false,nativeExecuted:false,browserExecuted:false,cloudExecuted:false,
      executionApproved:false,activationEnabled:false,releaseReady:false,packageComplete:false}};
}catch{return fail();}}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{if(process.argv.length!==3||process.argv[2]!=='--emit-current-source')fail();console.log(JSON.stringify(buildCurrentSourceR01()));}
  catch{console.error('P8_CURRENT_SOURCE_R01_DENIED');process.exitCode=1;}
}
