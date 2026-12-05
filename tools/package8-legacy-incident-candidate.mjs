// In-memory source preparation only. No SDK, archive/output writes or adoption.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const root=new URL('../',import.meta.url);
export const INPUTS=Object.freeze({
  'functions/index.js':'0aabe315abbcb65be88dd2ec5917ea94aa694a64f99d38dbe47c0dd13f5d5ad5',
  'firestore.linked-field.candidate.rules':'54a19796b918d1037da131add0d521168d1251ced9a55b2f175849ef1b00312c',
  'assets/js/legacy-field-form-boundary.js':'74144bc8db04a3a5f586f48a934b6abd88ec818ddabb4f32d7e7a45c7eb3839b'
});
export const sha=body=>createHash('sha256').update(body).digest('hex');
function readSource(name){
  if(!Object.hasOwn(INPUTS,name))throw Error('CANDIDATE_SOURCE_PATH');
  const file=new URL(name,root),stat=fs.lstatSync(file);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>262144)throw Error('CANDIDATE_SOURCE_FILE');
  return fs.readFileSync(file);
}
function once(source,before,after){
  if(source.split(before).length!==2)throw Error('CANDIDATE_PATCH_DRIFT');
  // Callback preserves literal rule regex dollars; replacement-string $'/$&
  // expansion must never duplicate or rewrite the reviewed source remainder.
  return source.replace(before,()=>after);
}
export function buildLegacyIncidentCandidates(read=readSource){
  const inputs={};
  for(const [name,pin] of Object.entries(INPUTS)){
    const bytes=read(name);
    if(sha(bytes)!==pin)throw Error('CANDIDATE_SOURCE_HASH');
    inputs[name]=bytes.toString('utf8').replaceAll('\r\n','\n');
  }
  const boundary=inputs['assets/js/legacy-field-form-boundary.js'];
  let policy=once(boundary,'export const LEGACY_INCIDENT_UNAVAILABLE','const LEGACY_INCIDENT_UNAVAILABLE');
  policy=once(policy,'export function canUseLegacyFieldForm','function canUseLegacyFieldForm');
  policy="'use strict';\n"+policy+'\nmodule.exports=Object.freeze({canUseLegacyFieldForm});\n';

  let backend=inputs['functions/index.js'];
  backend=once(backend,"const admin = require('./firebase-admin-compat');",
    "const {canUseLegacyFieldForm}=require('./legacy-field-form-boundary');\nconst admin = require('./firebase-admin-compat');");
  backend=once(backend,"  if (!request.auth?.uid) throw new HttpsError('unauthenticated', 'Sign in before submitting a PAL form.');",
    "  if (!request.auth?.uid) throw new HttpsError('unauthenticated', 'Sign in before submitting a PAL form.');\n  if (!canUseLegacyFieldForm(request.data)) throw new HttpsError('failed-precondition', 'Incident submission requires the secure incident workflow.');");
  backend=once(backend,"const allowedForms = new Set(['harness-checklist','scissor-lift-inspection','scaffold-checklist','incident-report','decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist']);",
    "const allowedForms = new Set(['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist']);");
  backend=once(backend,"      const row = doc.data() || {};\n      history.push({",
    "      const row = doc.data() || {};\n      if (!canUseLegacyFieldForm({...row,id:doc.id})) return;\n      history.push({");
  backend=once(backend,"    const row = formDoc.data() || {};\n    const projectSnap = await projectRef.get().catch(() => null);",
    "    const row = formDoc.data() || {};\n    if (!canUseLegacyFieldForm({...row,id:formDoc.id})) continue;\n    const projectSnap = await projectRef.get().catch(() => null);");

  // Compile the same literal metadata aliases to a case-insensitive,
  // punctuation-tolerant regular expression using only explicit character
  // classes, concatenation, alternation and anchors (no engine-specific flags).
  const aliases=boundary.match(/const incidentNames = new Set\(\[([\s\S]*?)\]\);/);
  if(!aliases)throw Error('CANDIDATE_ALIAS_DRIFT');
  const names=Array.from(aliases[1].matchAll(/'([a-z]+)'/g),match=>match[1]);
  if(names.length!==6||new Set(names).size!==6||aliases[1].replace(/'([a-z]+)'|[\s,]/g,''))throw Error('CANDIDATE_ALIAS_DRIFT');
  const gap='[^a-zA-Z0-9]*';
  const pattern='^'+gap+'('+names.map(name=>[...name].map(c=>'['+c+c.toUpperCase()+']').join(gap)).join('|')+')'+gap+'$';
  const helper=`    // Legacy incident metadata is NOT ownership or reviewer authority.
    // Missing fields retain legacy compatibility; malformed present fields deny.
    function legacyIncidentKind(value) {
      return !(value is string) || value.matches('${pattern}');
    }
    function legacyIncidentRecord(data) {
      return (data.keys().hasAny(['formKey']) && legacyIncidentKind(data.formKey))
        || (data.keys().hasAny(['sourcePageId']) && legacyIncidentKind(data.sourcePageId))
        || (data.keys().hasAny(['formTitle']) && legacyIncidentKind(data.formTitle));
    }

`;
  let rules=inputs['firestore.linked-field.candidate.rules'];
  rules=once(rules,'    function linkedFieldServerRecord(formId, data) {',helper+'    function linkedFieldServerRecord(formId, data) {');
  rules=once(rules,"      return formId.matches('^s_[0-9a-f]{64}$')",
    "      return legacyIncidentRecord(data) || formId.matches('^s_[0-9a-f]{64}$')");
  rules=once(rules,`      match /reports/{reportId} {
        allow read: if isProjectMemberById(projectId);
        allow create: if isProjectMemberById(projectId);
        allow update: if isOffice();
        allow delete: if false;
      }`, `      match /reports/{reportId} {
        allow read: if !linkedFieldServerRecord(reportId, resource.data)
          && isProjectMemberById(projectId);
        allow create: if !linkedFieldServerRecord(reportId, request.resource.data)
          && isProjectMemberById(projectId);
        allow update: if !linkedFieldServerRecord(reportId, resource.data)
          && !linkedFieldServerRecord(reportId, request.resource.data) && isOffice();
        allow delete: if false;
      }`);
  return Object.freeze({backend,policy,rules,pattern,
    hashes:Object.freeze({backend:sha(backend),policy:sha(policy),rules:sha(rules)}),
    state:'IN_MEMORY_UNADOPTED_CANDIDATES_NO_RULES_COMPILER_SDK_OR_RUNTIME_CREDIT'});
}
