'use strict';

const {normalizeFieldFormPayload} = require('./linked-field-form-payload');
const catalog = require('./linked-field-form-catalog.json');
const VERSION = 'inspection-completion-v1';
const forms = Object.freeze({
  'harness-checklist': ['inspector_name',19,'FAIL',null],
  'scissor-lift-inspection': ['operator_name',45,'NO','operator_signature'],
  'scaffold-checklist': ['inspector_name',25,'No','inspector_signature'],
  'decon-setup-checklist': ['inspector_name',8,'No',null],
  'ppe-inspection-checklist': ['inspector_name',8,'Fail',null],
  'respirator-checklist': ['inspector_name',8,'No',null],
  'demolition-safety-checklist': ['inspector_name',9,'No',null]
});
const deny = () => { throw new Error('LINKED_FIELD_COMPLETION_DENIED'); };

// Completeness/defect recording, NOT equipment release or safety certification.
// Content normalization enforces exact existing choices (including per-item N/A).
function reviewInspection(formType,payload) {
  try {
    if (!Object.hasOwn(forms,formType)) return deny();
    const data=normalizeFieldFormPayload(formType,payload);
    const [name,count,defect,signature]=forms[formType];
    const answers=Object.entries(catalog.forms[formType]).filter(([,r])=>r.kind === 'radio');
    if (answers.length !== count || !data.date?.trim() || !data[name]?.trim()) return deny();
    let hasDefects=false;
    for (const [key,rule] of answers) {
      if (!rule.values.includes(defect) || !Object.hasOwn(data,key) || !rule.values.includes(data[key])) return deny();
      if (data[key] === defect) hasDefects=true;
    }
    if (signature && (!data[signature]?.trim() || data.attestation_confirmed !== 'yes')) return deny();
    return Object.freeze({policyVersion:VERSION,complete:true,hasDefects});
  } catch { return deny(); }
}

// Only the two existing typed-signature controls are attestations. The writer
// binds this declaration to its verified actor and the same server commit time;
// the audit never contains the typed name. No client UID/time is trusted.
function inspectionAttestation(formType,payload) {
  const signature=Object.hasOwn(forms,formType) ? forms[formType][3] : null;
  if (signature) reviewInspection(formType,payload);
  return signature ? Object.freeze({policyVersion:VERSION,kind:'typed-name',field:signature,
    typedName:payload[signature],confirmed:true}) : null;
}
module.exports={reviewInspection,inspectionAttestation};
