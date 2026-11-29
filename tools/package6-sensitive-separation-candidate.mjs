// Source-only cutover built on the existing incident/ownership candidate.
// Frozen entry/rules and historical qualified bundles remain unchanged.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildLegacyIncidentCandidates} from './package8-legacy-incident-candidate.mjs';
const hash=s=>createHash('sha256').update(s).digest('hex');
const BASE_PINS=Object.freeze({
  'firestore.rules':'1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7',
  'storage.rules':'997709e33407aeda39e58bfc2a2c9850d79442d05533a2e0a62910a5d69d5730'
});
function pinned(name){const raw=fs.readFileSync(new URL('../'+name,import.meta.url));if(hash(raw)!==BASE_PINS[name])throw Error('P6_RULE_SOURCE_DRIFT');return raw.toString('utf8').replaceAll('\r\n','\n');}
function once(source,before,after){
  if(source.split(before).length!==2)throw Error('P6_SEPARATION_SOURCE_DRIFT');
  return source.replace(before,()=>after);
}
export function buildSensitiveSeparationCandidate(){
  const prior=buildLegacyIncidentCandidates();let backend=prior.backend;
  // Start from CURRENT configured rules, not the older ownership candidate's
  // weaker active-profile definitions. Direct whole-form browser access cannot
  // safely redact nested payroll fields. The accepted trusted-reader/writer
  // cutover must be integrated before these deny rules can be adopted.
  let rules=pinned('firestore.rules');
  const directStart=rules.indexOf('      match /reports/{reportId} {'),directEnd=rules.indexOf('    match /employees/{employeeId} {');
  if(directStart<0||directEnd<=directStart)throw Error('P6_RULE_FENCE_DRIFT');
  rules=once(rules,rules.slice(directStart,directEnd),
    '      match /reports/{reportId} {\n        allow read, write, delete: if false;\n      }\n      match /fieldForms/{formId} {\n        allow read, write, delete: if false;\n      }\n    }\n\n');
  backend=once(backend,"const admin = require('./firebase-admin-compat');",
    "const {ordinaryCrewCheckin,isSensitiveOrdinaryRecord}=require('./sensitive-ordinary-projection');\nconst admin = require('./firebase-admin-compat');");
  backend=once(backend,"  if (!canUseLegacyFieldForm(request.data)) throw new HttpsError('failed-precondition', 'Incident submission requires the secure incident workflow.');",
    "  if (!canUseLegacyFieldForm(request.data)) throw new HttpsError('failed-precondition', 'Incident submission requires the secure incident workflow.');\n  if (isSensitiveOrdinaryRecord(request.data)) throw new HttpsError('permission-denied', 'Use the protected payroll or identity workflow.');");
  backend=once(backend,"      if (!canUseLegacyFieldForm({...row,id:doc.id})) return;",
    "      if (!canUseLegacyFieldForm({...row,id:doc.id}) || isSensitiveOrdinaryRecord(row)) return;");
  backend=once(backend,"    if (!canUseLegacyFieldForm({...row,id:formDoc.id})) continue;",
    "    if (!canUseLegacyFieldForm({...row,id:formDoc.id}) || isSensitiveOrdinaryRecord(row)) continue;");
  backend=once(backend,"    let payroll = newestMatchingForm(fieldForms, ['daily-payroll'], workDate);",
    "    const protectedPayroll = await db.collection('sensitivePayrollForms').where('projectId', '==', access.project.id).where('workDate', '==', workDate).limit(1).get();\n    let payroll = protectedPayroll.docs.map(row => ({ id:row.id, ...row.data() }))[0];");
  backend=once(backend,"const payrollRef = await db.collection('projects').doc(access.project.id).collection('fieldForms').add({",
    "const payrollRef = await db.collection('sensitivePayrollForms').add({\n        workDate,");
  backend=once(backend,"  const submissionRef = sessionRef.collection('submissions').doc(confirmation);",
    "  const ordinarySubmissionRef = sessionRef.collection('submissions').doc(confirmation);\n  const submissionRef = db.collection('sensitiveDailyAccessVaults').doc(crypto.createHash('sha256').update(token+'\\0'+confirmation).digest('hex'));");
  backend=once(backend,"      const ref = db.collection('projects').doc(session.projectId).collection('fieldForms').doc(form.formId);",
    "      const ref = form.key === 'payroll' ? db.collection('sensitivePayrollForms').doc(form.formId)\n        : db.collection('projects').doc(session.projectId).collection('fieldForms').doc(form.formId);");
  backend=once(backend,"      formDocs.push({ form, ref, data:snap.data() || {} });",
    "      const formData=snap.data() || {};\n      if (form.key !== 'payroll' && isSensitiveOrdinaryRecord(formData)) throw new HttpsError('permission-denied', 'Use the protected payroll or identity workflow.');\n      formDocs.push({ form, ref, data:formData });");
  backend=once(backend,"    transaction.create(submissionRef, {\n      confirmation, employeeName, timeIn, timeOut:'', unionLocal, last4Ssn, signature, confirmedFormKeys,",
    "    const protectedSubmission = {\n      confirmation, employeeName, timeIn, timeOut:'', unionLocal, last4Ssn, signature, confirmedFormKeys,");
  backend=once(backend,"      submittedAt:admin.firestore.FieldValue.serverTimestamp(), submittedAtText:nowText, status:'Checked In', totalHours:'', regularHours:'', overtimeHours:''\n    });",
    "      submittedAt:admin.firestore.FieldValue.serverTimestamp(), submittedAtText:nowText, status:'Checked In', totalHours:'', regularHours:'', overtimeHours:''\n    };\n    transaction.create(submissionRef, protectedSubmission);\n    transaction.create(ordinarySubmissionRef, ordinaryCrewCheckin(protectedSubmission));");
  backend=once(backend,"  const submissionRef = sessionRef.collection('submissions').doc(submissionId);",
    "  const ordinarySubmissionRef = sessionRef.collection('submissions').doc(submissionId);\n  const submissionRef = db.collection('sensitiveDailyAccessVaults').doc(crypto.createHash('sha256').update(token+'\\0'+submissionId).digest('hex'));");
  backend=once(backend,"      payrollRef = db.collection('projects').doc(session.projectId).collection('fieldForms').doc(payroll.formId);",
    "      payrollRef = db.collection('sensitivePayrollForms').doc(payroll.formId);");
  const update="    transaction.update(submissionRef, { timeIn, timeOut, regularHours:hours.regular.toFixed(2), overtimeHours:hours.overtime.toFixed(2), totalHours:hours.total.toFixed(2), status:'Checked Out', updatedAt:admin.firestore.FieldValue.serverTimestamp() });";
  backend=once(backend,update,update+"\n    transaction.update(ordinarySubmissionRef, { timeIn, timeOut, regularHours:hours.regular.toFixed(2), overtimeHours:hours.overtime.toFixed(2), totalHours:hours.total.toFixed(2), status:'Checked Out', updatedAt:admin.firestore.FieldValue.serverTimestamp() });");

  // Whole-document access must deny, not pretend rules can redact SSN fields.
  // Explicit known schemas only; not a claim of arbitrary nested/content DLP.
  const helper=`    function p6SensitiveFields(data) {
      return data.keys().hasAny(['ssn','ssn4','last4Ssn','ssnLast4','socialSecurityNumber',
        'w4Form','payrollIdFiles','payrollIdNotes','bankAccount','bankAccountNumber','routingNumber','bankRoutingNumber',
        'accountNumber','directDeposit','iban','swiftCode','salary','hourlyRate','payRate','grossPay','netPay']);
    }
`;
  rules=once(rules,'    match /projects/{projectId} {',helper+'    match /projects/{projectId} {');
  rules=once(rules,"    match /newHireIntakes/{intakeId} {\n      // Package 4: public access is server-controlled through a separate expiring token.\n      // A document ID is never sufficient authority to read or change an intake packet.\n      allow get: if isOffice();\n      allow list: if isOffice();\n      allow create, update: if isOffice();",
    "    match /newHireIntakes/{intakeId} {\n      // Legacy sensitive records stay stored but cannot be read by browsers.\n      allow get, list: if isOffice() && !p6SensitiveFields(resource.data);\n      allow create: if isOffice() && !p6SensitiveFields(request.resource.data);\n      allow update: if isOffice() && !p6SensitiveFields(resource.data) && !p6SensitiveFields(request.resource.data);");
  rules=once(rules,"      match /submissions/{submissionId} {\n        allow read: if activeProfile() && (",
    "      match /submissions/{submissionId} {\n        allow read: if !p6SensitiveFields(resource.data) && activeProfile() && (");
  rules=once(rules,'    match /sensitiveIntakeVaults/{intakeId} {',
    '    match /sensitiveDailyAccessVaults/{recordId} {\n      allow read, write, delete: if false;\n    }\n    match /sensitivePayrollForms/{recordId} {\n      allow read, write, delete: if false;\n    }\n\n    match /sensitiveIntakeVaults/{intakeId} {');
  rules=once(rules,"    match /employees/{employeeId} {\n      allow read: if isOffice();\n      allow create, update: if isOffice();",
    "    match /employees/{employeeId} {\n      allow read: if isOffice() && !p6SensitiveFields(resource.data);\n      allow create: if isOffice() && !p6SensitiveFields(request.resource.data);\n      allow update: if isOffice() && !p6SensitiveFields(resource.data) && !p6SensitiveFields(request.resource.data);");
  let storage=pinned('storage.rules');
  storage=once(storage,"    match /newHireIntakes/{intakeId}/{folder}/{fileName} {\n      allow read: if isOffice();",
    "    match /newHireIntakes/{intakeId}/{folder}/{fileName} {\n      allow read: if folder == 'certUploads' && isOffice();");
  storage=once(storage,"      allow write: if isOffice() && isSafeUpload(25 * 1024 * 1024);\n      allow delete: if false;\n    }\n\n    match /quarantine/",
    "      allow write: if folder == 'certUploads' && isOffice() && isSafeUpload(25 * 1024 * 1024);\n      allow delete: if false;\n    }\n\n    match /quarantine/");
  const projection=fs.readFileSync(new URL('../functions/sensitive-ordinary-projection.js',import.meta.url),'utf8');
  let ordinaryHistory=fs.readFileSync(new URL('../functions/ordinary-field-history.js',import.meta.url),'utf8').replaceAll('\r\n','\n');
  ordinaryHistory=once(ordinaryHistory,"const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');",
    "const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');\nconst {isSensitiveOrdinaryRecord}=require('./sensitive-ordinary-projection');");
  ordinaryHistory=once(ordinaryHistory,'  if(!canUseLegacyFieldForm({...row,id}))return null;',
    '  if(!canUseLegacyFieldForm({...row,id})||isSensitiveOrdinaryRecord(row))return null;');
  return Object.freeze({backend,rules,storage,projection,ordinaryHistory,hashes:{backend:hash(backend),rules:hash(rules),storage:hash(storage),projection:hash(projection),ordinaryHistory:hash(ordinaryHistory)},
    state:'LOCAL_UNADOPTED_SOURCE_NO_SDK_RULES_COMPILER_OR_DEPLOYMENT_CREDIT'});
}
