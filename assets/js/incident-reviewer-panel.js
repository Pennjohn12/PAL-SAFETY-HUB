import {createIncidentReviewerWorkspace} from './incident-reviewer-workspace.js';
import {createIncidentReviewerStatusDomView} from './incident-reviewer-status-dom-view.js';

// Local inactive-page candidate. Explicit exact incident/reviewer selectors,
// never email/search/role authority or incident contents. Host MUST reset this
// panel before changing Auth/project and close on teardown/activation removal.
const fail=()=>{throw Error('INCIDENT_REVIEWER_PANEL_UNAVAILABLE');};
export function createIncidentReviewerPanel({root,callables,getContext,readActivationMode}={}){
  const document=root?.ownerDocument;
  if(root?.nodeType!==1||typeof root.replaceChildren!=='function'||typeof document?.createElement!=='function'||
    typeof getContext!=='function'||typeof readActivationMode!=='function')return fail();
  let epoch=0,closed=false,workspace;
  const text=(tag,value)=>{const node=document.createElement(tag);node.textContent=value;return node;};
  const title=text('h2','Manage an incident reviewer'),note=text('p','Authorized Admins only; fresh MFA is required. Enter the exact incident record ID and reviewer UID. A lookup does not grant access.');
  const incident=document.createElement('input'),reviewer=document.createElement('input');
  incident.type=reviewer.type='text';incident.value=reviewer.value='';incident.maxLength=66;reviewer.maxLength=128;
  incident.setAttribute('aria-label','Incident record ID');reviewer.setAttribute('aria-label','Reviewer UID');
  const check=text('button','Check reviewer assignment');check.type='button';
  const message=text('p','Choose a project, then explicitly check an assignment.'),display=document.createElement('div');
  message.setAttribute('role','status');message.setAttribute('aria-live','polite');
  const nonce=()=>{
    // Fresh operation identifiers, not authorization. No weak/random fallback,
    // storage, silent re-key or retry if the browser provider is unavailable.
    if(typeof globalThis.crypto?.randomUUID!=='function')return fail();return globalThis.crypto.randomUUID();
  };
  async function invoke(action){
    if(closed)return;const token=++epoch;
    const current=()=>{if(closed||token!==epoch)return fail();};
    try{
      if(readActivationMode()!=='enabled')return fail();
      current();message.textContent='Checking reviewer assignment…';current();const result=await action(current);
      if(closed||token!==epoch)return;
      if(readActivationMode()!=='enabled')return fail();
      current();
      message.textContent=result.status==='loaded'?'Assignment status checked. Choose an explicit action.':
        result.status==='recorded'?'Reviewer change recorded. Check the assignment again before another action.':
        result.status==='unconfirmed'?'Change not confirmed. It may have committed. Check the assignment; do not automatically retry.':
        result.status==='ignored'?'Selection changed. Check the assignment again.':'Reviewer assignment is unavailable.';
    }catch{if(!closed&&token===epoch){workspace.reset();if(!closed&&token===epoch)message.textContent='Reviewer assignment is unavailable.';}}
  }
  const view=createIncidentReviewerStatusDomView({root:display,onAction:action=>invoke(current=>{
    const intent={action,correlationId:nonce(),idempotencyKey:nonce()};current();return workspace.change(intent);
  })});
  workspace=createIncidentReviewerWorkspace({callables,getContext,readActivationMode,statusView:view});
  check.addEventListener('click',()=>{void invoke(current=>{
    const context=getContext(),request={projectId:context.projectId,submissionId:incident.value,
      reviewerUid:reviewer.value,correlationId:nonce()};current();return workspace.inspect(request);
  });});
  // Editing selectors immediately invalidates the old result/buttons/version,
  // even before another check. Merely typing never makes a backend request.
  for(const input of [incident,reviewer])input.addEventListener('input',()=>{
    if(closed)return;const token=++epoch;workspace.reset();if(!closed&&token===epoch)message.textContent='Selectors changed. Check the assignment again.';
  });
  root.replaceChildren(title,note,incident,reviewer,check,message,display);
  return Object.freeze({
    reset(){if(closed)return false;const token=++epoch;incident.value='';if(closed||token!==epoch)return false;
      reviewer.value='';if(closed||token!==epoch)return false;const cleared=workspace.reset();if(closed||token!==epoch)return false;
      message.textContent='Choose a project, then explicitly check an assignment.';return cleared;},
    close(){if(closed)return;++epoch;closed=true;check.disabled=incident.disabled=reviewer.disabled=true;
      workspace.close();message.textContent='Reviewer assignment is unavailable.';}
  });
}
