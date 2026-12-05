// Shared synthetic page/Auth/storage fixture; no SDK/native browser or network.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {fieldWorkflowWriteAllowed,FIELD_WORKFLOW_HOLD_MESSAGE,PAL_FIELD_WORKFLOW_DELIVERY_MODE} from '../../assets/js/field-workflow-delivery-policy.js';
export const inspectionHome=fs.readFileSync(new URL('../../index.html',import.meta.url),'utf8');
function definition(name){const marker='    function '+name+'(',start=inspectionHome.indexOf(marker);assert(start>=0,name);
  const tail=inspectionHome.slice(start+marker.length),next=/\n    (?:async )?function /.exec(tail);assert(next);return inspectionHome.slice(start,start+marker.length+next.index);}
export const inspectionKeys=['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist',
  'ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist'];
export function inspectionDraftFixture(key=inspectionKeys[0],install=null){
  let uid=null,hook=null,readerHook=null,fail=false;const storage=new Map(),reads=[],writes=[],messages=[];
  const field={name:'inspector_name',type:'text',value:''},confirm={name:'attestation_confirmed',type:'checkbox',checked:true};
  const page={id:key,hidden:false,inert:false,style:{setProperty(){},removeProperty(){}},querySelectorAll:()=>[field,confirm]};
  const form={dataset:{saveKey:key},closest:()=>page,elements:{}};page.querySelector=()=>form;
  const window={location:{search:''},readPalReuseActor:()=>{readerHook?.();return uid;},toastPalMessage:v=>messages.push(v)};
  const c=vm.createContext({fieldWorkflowWriteAllowed,FIELD_WORKFLOW_HOLD_MESSAGE,PAL_FIELD_WORKFLOW_DELIVERY_MODE,window,URLSearchParams,document:{querySelectorAll:s=>s==='form[data-save-key]'?[form]:[],
    querySelector:()=>page,getElementById:id=>id===key?page:null},localStorage:{
      getItem:k=>{reads.push(k);hook?.('read');return storage.get(k)||null;},
      setItem:(k,v)=>{if(fail)throw Error('PRIVATE storage');writes.push(k);storage.set(k,v);hook?.('write');},
      removeItem(){throw Error('Deletion prohibited');}}});
  if(install)install(c);
  else vm.runInContext(['employeeFormReuseSession','readEmployeeFormReuseActor','holdEmployeeFormReuseView','employeeFormReuseFresh',
    'handleEmployeeFormReuseAuthChange','captureEmployeeFormReusePageAccess','captureEmployeeFormReuseSubmission','registerEmployeeFormReusePreview',
    'isOwnerBoundInspectionKey','inspectionDraftSession','captureInspectionDraftPageAccess','handleInspectionDraftAuthChange',
    'restoreInspectionDrafts','savePalFormLocally','isPalSensitiveLocalSaveKey','inspectionDraftScope','fillForm','restoreForms',
    'collectNamedDocumentFields','formToJSON'].map(definition).join('\n'),c);
  // Install the actual privacy module in this browser realm. No SDK/module
  // resolution or page initialization; production installs it before Auth hooks.
  if(!install)vm.runInContext(fs.readFileSync(new URL('../../assets/js/security/sensitive-ordinary-boundary.js',import.meta.url),'utf8')
    .replace('export {isSensitiveOrdinaryRecord};','')+'\nwindow.palSensitiveOrdinaryRecord=isSensitiveOrdinaryRecord;',c);
  if(!install)window.capturePalDraftPageAccess=c.captureInspectionDraftPageAccess;
  const ownerKey=actor=>`pal-owner-draft-v1:${actor}:${key}`;
  return {c,window,page,form,field,confirm,storage,reads,writes,messages,ownerKey,
    live:v=>uid=v,emit:v=>{uid=v;c.handleInspectionDraftAuthChange();},hook:fn=>hook=fn,readerHook:fn=>readerHook=fn,fail:()=>fail=true,
    saved:actor=>({version:'pal-owner-draft-v1',actorUid:actor,formKey:key,documentData:{inspector_name:'Synthetic '+actor,attestation_confirmed:'yes'}})};
}
