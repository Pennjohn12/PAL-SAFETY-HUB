import {createLinkedFieldPendingSdkPorts} from './linked-field-pending-sdk-ports.js';
import {createLinkedFieldSubmissionSdkPorts} from './linked-field-submission-sdk-ports.js';
import {createLinkedFieldServerRecoveryWorkspace} from './linked-field-server-recovery-workspace.js';
import {createLinkedFieldPendingHost} from './linked-field-pending-host.js';

// Disabled-page composition only. Existing Auth/SDK supplied by the page; no
// app initialization, automatic RPC, submission UI, private storage or resend.
const FORMS=Object.freeze([
  ['harness-checklist','Harness checklist'],['scissor-lift-inspection','Scissor lift inspection'],
  ['scaffold-checklist','Scaffold checklist'],['decon-setup-checklist','Decon setup checklist'],
  ['ppe-inspection-checklist','PPE inspection checklist'],['respirator-checklist','Respirator checklist'],
  ['demolition-safety-checklist','Demolition safety checklist']
]);
export function createLinkedFieldPendingPanel({root,app,auth,onAuthStateChanged,getFunctions,httpsCallable,readActivationMode}){
  let host=null,workspace=null,closed=false,project=null,epoch=0;
  const buttons=[],doc=root.ownerDocument;
  const heading=doc.createElement('h2'),note=doc.createElement('p'),controls=doc.createElement('div'),view=doc.createElement('div');
  heading.textContent='Recover a saved inspection';
  note.textContent='Choose an inspection, then explicitly list and verify saved requests. Nothing is resent. Older offline work remains held.';
  function stop(){
    if(closed)return;closed=true;++epoch;project=null;
    for(const b of buttons)b.disabled=true;
    try{if(host)host.close();else workspace?.close();}catch{}
  }
  const ready=()=>!closed&&readActivationMode()==='enabled'&&app?.options?.projectId==='pal-safety-hub-staging';
  for(const [formType,label] of FORMS){
    const button=doc.createElement('button');button.type='button';button.textContent='Recover: '+label;button.disabled=true;
    button.addEventListener('click',()=>{
      const token=epoch,p=project;
      try{
        if(!ready()||p===null||button.disabled)return;
        // Selection renders controls only; a separate explicit click lists data.
        host.selectInspection({projectId:p,formType});
        if(token!==epoch||project!==p||!ready())return;
      }catch{stop();}
    });buttons.push(button);controls.append(button);
  }
  root.replaceChildren(heading,note,controls,view);
  try{
    if(ready()){
      const sdk={app,getFunctions,httpsCallable,readActivationMode};
      workspace=createLinkedFieldServerRecoveryWorkspace({auth,onAuthStateChanged,readActivationMode,
        pendingCallables:createLinkedFieldPendingSdkPorts(sdk),submissionCallables:createLinkedFieldSubmissionSdkPorts(sdk)});
      host=createLinkedFieldPendingHost({root:view,auth,onAuthStateChanged,workspace,readActivationMode});
    }
  }catch{stop();throw Error('FIELD_PENDING_PANEL_UNAVAILABLE');}
  return Object.freeze({
    selectProject(value){
      const token=++epoch;project=null;for(const b of buttons)b.disabled=true;
      try{
        if(!host||!host.reset()||token!==epoch||!ready())return false;
        if(value===null)return true;
        if(typeof value!=='string'||!/^[A-Za-z0-9_-]{1,128}(?![\s\S])/.test(value))return false;
        project=value;for(const b of buttons)b.disabled=false;return true;
      }catch{stop();return false;}
    },
    close:stop,activationChanged:stop
  });
}
