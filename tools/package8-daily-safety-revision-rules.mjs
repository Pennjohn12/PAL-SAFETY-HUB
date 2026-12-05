// IN-MEMORY inactive derivative only: no rule/config writes or compiler credit.
import {buildLegacyIncidentCandidates,sha} from './package8-legacy-incident-candidate.mjs';
export function buildDailySafetyRevisionRules(read){
  const base=buildLegacyIncidentCandidates(read),patches=[];
  const once=(before,after)=>{
    if(rules.split(before).length!==2)throw Error('REVISION_RULE_SOURCE_DRIFT');
    rules=rules.replace(before,()=>after);patches.push({before,after});
  };
  let rules=base.rules;
  // ID reservation is required even if a browser strips server-owned markers.
  once("formId.matches('^s_[0-9a-f]{64}$')","formId.matches('^[sr]_[0-9a-f]{64}$')");
  const anchor='    match /employeeFieldSubmissionOperations/{document=**} { allow read, write: if false; }';
  once(anchor,"    match /dailySafetyRevisionOperations/{document=**} { allow read, write: if false; }\n"
    +"    match /dailySafetyRevisionAudits/{document=**} { allow read, write: if false; }\n"
    +"    match /dailySafetyRevisionSignatures/{document=**} { allow read, write: if false; }\n"
    +"    match /dailySafetyRevisionSignoffOperations/{document=**} { allow read, write: if false; }\n"
    +"    match /dailySafetyRevisionSignoffAudits/{document=**} { allow read, write: if false; }\n"
    +"    match /dailySafetyRevisionSignerBindings/{document=**} { allow read, write: if false; }\n"
    +"    match /dailySafetyRevisionAssignmentClaims/{document=**} { allow read, write: if false; }\n"
    +"    match /dailySafetyRevisionAssignmentOperations/{document=**} { allow read, write: if false; }\n"
    +"    match /dailySafetyRevisionAssignmentAudits/{document=**} { allow read, write: if false; }\n"+anchor);
  return Object.freeze({rules,sha256:sha(rules),patches:Object.freeze(patches),
    state:'INACTIVE_IN_MEMORY_SOURCE_ONLY',limits:'Not adopted/compiled/emulated/deployed. Browser role cannot read/write revisions or receipts. Legacy cutover, trusted fresh-signoff/history and real acceptance remain separate gates.'});
}
