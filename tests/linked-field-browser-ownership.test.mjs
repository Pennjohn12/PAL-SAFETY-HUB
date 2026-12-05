import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
const raw=fs.readFileSync(new URL('../firestore.employee-link.staging.rules',import.meta.url));
const baseline=raw.toString('utf8').replaceAll('\r\n','\n').trimEnd()+'\n';
const candidate=fs.readFileSync(new URL('../firestore.linked-field.candidate.rules',import.meta.url),'utf8').replaceAll('\r\n','\n');
const edits={
  "helper": "    // New submissions are server-owned. Browser role/legacy membership is not\n    // evidence of their provenance; reads require the authorized backend view.\n    function linkedFieldServerRecord(formId, data) {\n      return formId.matches('^s_[0-9a-f]{64}$')\n        || data.keys().hasAny([\n          'schemaVersion', 'operationId', 'requestFingerprint', 'binding',\n          'completion', 'payload', 'attestation'\n        ]);\n    }\n\n",
  "old": "      match /fieldForms/{formId} {\n        allow read: if isProjectMemberById(projectId);\n        allow create: if isProjectMemberById(projectId);\n        allow update: if isOffice() || (\n          isProjectMemberById(projectId) &&\n          request.resource.data.diff(resource.data).affectedKeys().hasOnly([\n            'documentData',\n            'updatedAt',\n            'updatedBy',\n            'updatedByName'\n          ])\n        );\n        allow delete: if false;\n      }",
  "newer": "      match /fieldForms/{formId} {\n        allow read: if !linkedFieldServerRecord(formId, resource.data)\n          && isProjectMemberById(projectId);\n        allow create: if !linkedFieldServerRecord(formId, request.resource.data)\n          && isProjectMemberById(projectId);\n        allow update: if !linkedFieldServerRecord(formId, resource.data)\n          && !linkedFieldServerRecord(formId, request.resource.data)\n          && (isOffice() || (\n          isProjectMemberById(projectId) &&\n          request.resource.data.diff(resource.data).affectedKeys().hasOnly([\n            'documentData',\n            'updatedAt',\n            'updatedBy',\n            'updatedByName'\n          ])\n        ));\n        allow delete: if false;\n      }",
  "namespaces": "    // Submission operation/audit records are never browser capabilities.\n    match /employeeFieldSubmissionOperations/{document=**} { allow read, write: if false; }\n    match /employeeFieldSubmissionAudits/{document=**} { allow read, write: if false; }\n    // Incident-specific reviewer authority is server-owned, never role-inferred.\n    match /incidentReviewerGrants/{document=**} { allow read, write: if false; }\n    match /incidentReviewerOperations/{document=**} { allow read, write: if false; }\n    match /incidentReviewerAudits/{document=**} { allow read, write: if false; }\n\n"
};
test('candidate is exact reviewed Staging baseline plus only server-record guard and five browser-denied namespaces',()=>{
  assert.equal(createHash('sha256').update(raw).digest('hex'),'5e5b73552c414da54f6ebd0531f486f9b161fc9102633b95e48cd7e4780bce2e');
  for(const key of ['helper','newer','namespaces'])assert.equal(candidate.split(edits[key]).length,2,key);
  assert.equal(candidate.replace(edits.newer,edits.old).replace(edits.helper,'').replace(edits.namespaces,''),baseline);
  assert.match(candidate,/match \/employeeFieldSubmissionOperations\/\{document=\*\*\} \{ allow read, write: if false; \}/);
  assert.match(candidate,/match \/employeeFieldSubmissionAudits\/\{document=\*\*\} \{ allow read, write: if false; \}/);
  for(const namespace of ['incidentReviewerGrants','incidentReviewerOperations','incidentReviewerAudits'])
    assert.ok(candidate.includes('match /'+namespace+'/{document=**} { allow read, write: if false; }'));
  for(const file of ['../firebase.json','../firebase.employee-link.staging.json']){
    assert.doesNotMatch(fs.readFileSync(new URL(file,import.meta.url),'utf8'),/firestore\.linked-field\.candidate\.rules/);
  }
});
function isServer(id,data){
  const expression=edits.helper.slice(edits.helper.indexOf('      return ')+13,edits.helper.lastIndexOf(';')).trim();
  const wrappedId={matches:regex=>new RegExp(regex).test(id)};
  const wrappedData={keys:()=>({hasAny:keys=>keys.some(k=>Object.hasOwn(data,k))})};
  return vm.runInNewContext(expression,{formId:wrappedId,data:wrappedData},{timeout:200});
}
test('actual guard expression rejects reserved paths and every partial server marker independent of browser role',()=>{
  const id='s_'+'a'.repeat(64);
  for(const role of ['anonymous','employee','office','admin']){
    assert.equal(isServer(id,{}),true,role);
    for(const key of ['schemaVersion','operationId','requestFingerprint','binding','completion','payload','attestation']){
      for(const value of [null,'',false,{},'forged'])assert.equal(isServer('legacy-auto-id',{[key]:value}),true,role+key);
    }
  }
  assert.equal(isServer('legacy-auto-id',{formKey:'harness-checklist',documentData:{notes:'Legacy'},createdAt:'Legacy timestamp'}),false);
});
test('candidate guards both stored and proposed state before Office override; legacy editing allowlist is byte-identical',()=>{
  assert.ok(edits.newer.includes('allow read: if !linkedFieldServerRecord(formId, resource.data)'));
  assert.ok(edits.newer.includes('allow create: if !linkedFieldServerRecord(formId, request.resource.data)'));
  assert.ok(edits.newer.includes('allow update: if !linkedFieldServerRecord(formId, resource.data)\n          && !linkedFieldServerRecord(formId, request.resource.data)\n          && (isOffice() || ('));
  const update=(id,before,after,legacyAllows)=>!isServer(id,before)&&!isServer(id,after)&&legacyAllows;
  for(const legacyAllows of [false,true]){
    assert.equal(update('s_'+'a'.repeat(64),{}, {},legacyAllows),false);
    assert.equal(update('legacy',{binding:{}},{},legacyAllows),false);
    assert.equal(update('legacy',{}, {schemaVersion:'linked-field-submission-v1'},legacyAllows),false);
    assert.equal(update('legacy',{payload:{}},{payload:{}},legacyAllows),false);
    assert.equal(update('legacy',{documentData:{}},{documentData:{notes:'Edit'}},legacyAllows),legacyAllows);
  }
  assert.equal(edits.newer.match(/affectedKeys\(\)\.hasOnly\(\[([\s\S]*?)\]\)/)[1],edits.old.match(/affectedKeys\(\)\.hasOnly\(\[([\s\S]*?)\]\)/)[1]);
});
