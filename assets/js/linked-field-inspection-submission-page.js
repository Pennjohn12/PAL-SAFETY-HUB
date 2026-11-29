import {createLinkedFieldPendingSdkPorts} from './linked-field-pending-sdk-ports.js';
import {createLinkedFieldSubmissionSdkPorts} from './linked-field-submission-sdk-ports.js';
import {createLinkedFieldServerRecoveryWorkspace} from './linked-field-server-recovery-workspace.js';
import {normalizeLinkedFieldPendingEntry} from './linked-field-submission-recovery.js';

// Local page integration only. No activation, SDK import/init, storage, legacy
// fallback, retry, receipt fabrication or deletion. Existing Auth is mandatory.
export const PAL_LINKED_INSPECTION_SUBMISSION_MODE='disabled';
const FORMS=['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist',
  'ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist'];
export function isLinkedInspection(formType,pageId){return FORMS.includes(formType)&&formType===pageId;}
const fail=()=>{throw Error('FIELD_INSPECTION_SUBMISSION_UNAVAILABLE');};
const state=status=>Object.freeze({status});
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(value,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];}));
}
export function createLinkedFieldInspectionSubmissionPage(options){
  let v;
  try{
    v=exact(options,['app','auth','onAuthStateChanged','getFunctions','httpsCallable','readActivationMode','readSelection','newId']);
    if([v.onAuthStateChanged,v.getFunctions,v.httpsCallable,v.readActivationMode,v.readSelection,v.newId].some(f=>typeof f!=='function')||
      v.readActivationMode()!=='enabled'||v.app?.options?.projectId!=='pal-safety-hub-staging')return fail();
  }catch{return fail();}
  let workspace=null,unsubscribe=null,closed=false,epoch=0,actor=null,busy=null,attempts=new WeakSet(),closeResult=true;
  function invalidate(){epoch++;workspace?.selectInspection(null);return !closed;}
  function close(){
    if(closed)return closeResult;closed=true;epoch++;actor=null;attempts=new WeakSet();
    try{if(workspace?.close()===false)closeResult=false;}catch{closeResult=false;}
    try{unsubscribe?.();}catch{closeResult=false;}unsubscribe=null;return closeResult;
  }
  function uid(user){if(user===null)return null;const id=user?.uid;if(typeof id!=='string'||!/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/.test(id))return fail();return id;}
  function context(){
    const token=epoch,a=actor;
    if(closed||a===null||v.readActivationMode()!=='enabled'||v.app?.options?.projectId!=='pal-safety-hub-staging'||uid(v.auth.currentUser)!==a)return fail();
    const s=exact(v.readSelection(),['form','formType','projectId']);
    if(s.form?.nodeType!==1||!FORMS.includes(s.formType)||typeof s.projectId!=='string'||!/^[A-Za-z0-9_-]{1,128}(?![\s\S])/.test(s.projectId)||
      token!==epoch||closed||actor!==a||uid(v.auth.currentUser)!==a||v.readActivationMode()!=='enabled')return fail();
    return Object.freeze({...s,actorUid:a,epoch:token});
  }
  const fresh=s=>{try{const c=context();return c.epoch===s.epoch&&c.actorUid===s.actorUid&&c.form===s.form&&c.formType===s.formType&&c.projectId===s.projectId;}catch{return false;}};
  try{
    const sdk={app:v.app,getFunctions:v.getFunctions,httpsCallable:v.httpsCallable,readActivationMode:v.readActivationMode};
    workspace=createLinkedFieldServerRecoveryWorkspace({auth:v.auth,onAuthStateChanged:v.onAuthStateChanged,readActivationMode:v.readActivationMode,
      pendingCallables:createLinkedFieldPendingSdkPorts(sdk),submissionCallables:createLinkedFieldSubmissionSdkPorts(sdk)});
    const stop=v.onAuthStateChanged(v.auth,user=>{
      if(closed)return;invalidate();actor=null;const token=epoch;
      try{const a=uid(user);if(a!==null&&uid(v.auth.currentUser)===a&&token===epoch&&!closed)actor=a;}catch{}
    },()=>{if(!closed){invalidate();actor=null;}});
    if(typeof stop!=='function')return fail();unsubscribe=stop;
  }catch{close();return fail();}
  return Object.freeze({invalidate,activationChanged:close,close,
    async submit(input){
      let start=null,ticket=null;
      try{
        start=context();if(busy===start.epoch)return state('busy');
        const data=exact(input,['form','formType','boundedFormPayload']);
        if(data.form!==start.form||data.formType!==start.formType||!fresh(start))return state('ignored');
        // One attempt per form instance in this page lifetime. Editing, Auth,
        // project navigation or a failed acknowledgement never generates a retry
        // key. Reload recovery uses the server list, not a private browser cache.
        if(attempts.has(start.form))return state('needs-verification');
        const idempotencyKey=v.newId(),correlationId=v.newId();
        const request=normalizeLinkedFieldPendingEntry({version:'canonical-inspection-pending-v1',actorUid:start.actorUid,
          request:{projectId:start.projectId,formType:start.formType,boundedFormPayload:data.boundedFormPayload,idempotencyKey,correlationId}}).request;
        if(!fresh(start))return state('ignored');
        // Retain only a nonprivate used-form marker, not payload or actor cache.
        attempts.add(start.form);ticket=start.epoch;busy=ticket;
        if(!workspace.selectInspection({projectId:start.projectId,formType:start.formType})||!fresh(start))return state('ignored');
        const result=await workspace.begin(request);
        return fresh(start)?result:state('ignored');
      }catch{return state(start&&!fresh(start)?'ignored':'denied');}
      finally{if(ticket!==null&&busy===ticket)busy=null;}
    }
  });
}
