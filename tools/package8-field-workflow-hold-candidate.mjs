// In-memory rollback SOURCE preparation only. No SDK, adoption or output writes.
import fs from 'node:fs';
import {buildLegacyIncidentCandidates,sha} from './package8-legacy-incident-candidate.mjs';
const root=new URL('../',import.meta.url);
export const HOLD_INPUTS=Object.freeze({
  'tools/package8-legacy-incident-candidate.mjs':'dfa92a372633b0defda842cb58e4a32ac1881fd2bb3f2763735f16c9dcc9ee4a',
  'storage.rules':'997709e33407aeda39e58bfc2a2c9850d79442d05533a2e0a62910a5d69d5730'
});
export const HELD_LEGACY_ROUTES=Object.freeze(['submitEmployeeFieldForm','createDailyAccessSession','submitDailyAccess','updateDailyAccessSubmission']);
export const HOLD_STATEMENT="  throw new HttpsError('failed-precondition', 'Field submission is on hold. No automatic resend.');\n";
function once(source,before,after){
  if(!before||source.split(before).length!==2)throw Error('HOLD_SOURCE_SHAPE');
  return source.replace(before,()=>after);
}
export function buildFieldWorkflowHoldCandidates(read=name=>fs.readFileSync(new URL(name,root))){
  const extra={};for(const [name,pin] of Object.entries(HOLD_INPUTS)){
    const bytes=read(name);if(!Buffer.isBuffer(bytes)||sha(bytes)!==pin)throw Error('HOLD_SOURCE_HASH');
    extra[name]=bytes.toString('utf8').replaceAll('\r\n','\n');
  }
  const base=buildLegacyIncidentCandidates(read),patches=[];
  const replace=(kind,source,before,after)=>{patches.push({kind,before,after});return once(source,before,after);};
  let backend=base.backend,rules=base.rules,storage=extra['storage.rules'];
  for(const route of HELD_LEGACY_ROUTES){
    const pattern=new RegExp('^exports\\.'+route+' = onCall\\(\\{[\\s\\S]*?\\}, async request => \\{\\n','gm');
    const matches=[...backend.matchAll(pattern)];if(matches.length!==1)throw Error('HOLD_HANDLER_SHAPE');
    const head=matches[0][0],start=matches[0].index,end=backend.indexOf('\n});',start+head.length);
    if(end<start||backend.slice(start+head.length,end).includes('\nexports.'))throw Error('HOLD_HANDLER_SHAPE');
    // Replace, rather than retain unreachable legacy mutation bodies. Original
    // frozen source/receipts remain intact on disk and in patch provenance.
    backend=replace('backend',backend,backend.slice(start,end+5),head+HOLD_STATEMENT+'});');
  }
  // Denial precedes ALL role branches, including Office. Reads unchanged.
  for(const [name,id] of [['fieldForms','formId'],['reports','reportId']]){
    const start='      match /'+name+'/{'+id+'} {',a=rules.indexOf(start),b=rules.indexOf('\n      }',a);
    if(a<0||b<a)throw Error('HOLD_RULE_SHAPE');const before=rules.slice(a,b);
    let count=0;const after=before.replace(/        allow (create|update): if [\s\S]*?;/g,(_m,op)=>{count++;return '        allow '+op+': if false;';});
    if(count!==2||!after.includes('allow delete: if false;'))throw Error('HOLD_RULE_SHAPE');
    rules=replace('rules',rules,before,after);
  }
  // Preserve unrelated docs/photos/certification/intake paths and all reads.
  storage=replace('storage',storage,"        'photos',\n        'dailyReports',\n        'jhaUploads'","        'photos'");
  const nested=`    match /projects/{projectId}/dailyReports/{reportId}/{fileName} {
      allow read: if isProjectMember(projectId);
      allow write: if isProjectMember(projectId) && isSafeUpload(25 * 1024 * 1024);
      allow delete: if false;
    }`;
  storage=replace('storage',storage,nested,nested.replace('allow write: if isProjectMember(projectId) && isSafeUpload(25 * 1024 * 1024);','allow write: if false;'));
  return {backend,rules,storage,patches,hashes:{backend:sha(backend),rules:sha(rules),storage:sha(storage)},
    state:'IN_MEMORY_LEGACY_HOLD_SOURCE_ONLY_UNADOPTED',
    limits:'No rules compiler/SDK/runtime or rollout readiness. Secure candidate mutation admission remains separate; source switch is not an atomic live kill switch. Existing session close/read routes remain unchanged. No activation, migration, cleanup or retention change.'};
}
