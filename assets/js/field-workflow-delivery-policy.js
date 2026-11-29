// Explicit PRE-cutover compatibility, not a Production rollback setting.
// Cutover must use 'secure'; rollback must use 'hold', never 'pre-cutover'.
// This client guard is not server authorization or a live remote kill switch.
export const PAL_FIELD_WORKFLOW_DELIVERY_MODE='pre-cutover';
export const FIELD_WORKFLOW_HOLD_MESSAGE='Submission is on hold. Existing drafts and pending requests have not been deleted or resent.';
export function fieldWorkflowWriteAllowed(mode,lane){
  if(!['legacy','secure'].includes(lane))return false;
  return mode==='pre-cutover'||(mode==='secure'&&lane==='secure');
}
// Conservative legacy UI guard, not authorization or a migration mechanism.
export function dailySafetyRequiresRevision(data){
  try{
    if(!data||typeof data!=='object'||Array.isArray(data))return true;
    if(data.supervisor_signature)return true;
    if(data.signIns!==undefined&&!Array.isArray(data.signIns))return true;
    return (data.signIns||[]).some(row=>!row||typeof row!=='object'||Boolean(row.signature));
  }catch{return true;}
}
export const DAILY_SAFETY_REVISION_REQUIRED='Signed safety sheets cannot be overwritten. A new revision with fresh signoff is required; the original remains unchanged.';
