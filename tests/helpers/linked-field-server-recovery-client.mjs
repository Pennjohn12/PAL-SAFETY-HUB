// Shared LOCAL server-backed client harness. Synthetic Auth/RPC/DB only; no SDK/browser/network.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {createLinkedFieldPendingSdkPorts} from '../../assets/js/linked-field-pending-sdk-ports.js';
import {createLinkedFieldServerRecoveryWorkspace} from '../../assets/js/linked-field-server-recovery-workspace.js';
import {createLinkedFieldHistoryController} from '../../assets/js/linked-field-history-controller.js';
const require=createRequire(import.meta.url),{createLinkedFieldSubmissionCallableCandidate,createLinkedFieldCallableCandidate}=require('../../functions/linked-field-callable-candidate');
const {createLinkedFieldReconciliationCallableCandidate}=require('../../functions/linked-field-reconciliation-callable-candidate');
const PREP='prepareLinkedFieldPendingV1',SUBMIT='submitLinkedEmployeeFieldFormV2',CONFIRM='reconcileLinkedEmployeeFieldSubmissionV1';
export function serverRecoveryClient(h,{lostSubmitAck=true,lostPrepareAck=false,intercept=async(_name,reply)=>reply,uid='auth-1'}={}){
  const auth={currentUser:{uid}},observers=new Set(),calls=[];let mode='enabled',selection=null,visible=null;
  const raw={...h.routes,...createLinkedFieldSubmissionCallableCandidate(h.options),...createLinkedFieldReconciliationCallableCandidate(h.options),...createLinkedFieldCallableCandidate(h.options)};
  const call=async(name,data)=>{
    calls.push(name);const reply=await raw[name]({auth:h.auth(auth.currentUser.uid),data});
    if((name===SUBMIT&&lostSubmitAck)||(name===PREP&&lostPrepareAck))throw Error('PRIVATE lost response');
    return {data:await intercept(name,reply)};
  };
  const app={options:{projectId:'pal-safety-hub-staging'}},pendingCallables=createLinkedFieldPendingSdkPorts({app,
    getFunctions:(_app,region)=>{assert.equal(region,'us-central1');return{};},httpsCallable:(_f,name)=>body=>call(name,body),readActivationMode:()=>mode});
  const api=createLinkedFieldServerRecoveryWorkspace({auth,onAuthStateChanged:(_a,next,error)=>{const o={next,error};observers.add(o);next(auth.currentUser);return()=>observers.delete(o);},
    pendingCallables,submissionCallables:{[SUBMIT]:b=>call(SUBMIT,b),[CONFIRM]:b=>call(CONFIRM,b)},readActivationMode:()=>mode});
  const history=createLinkedFieldHistoryController({getContext:()=>({actorUid:auth.currentUser?.uid,projectId:selection?.projectId}),
    readRecord:async selector=>(await raw.getLinkedEmployeeFieldRecordV1({auth:h.auth(auth.currentUser.uid),data:selector})),
    render:v=>{visible=v;},clear:()=>{visible=null;}});
  return {api,calls,history,visible:()=>visible,observers,app,auth,readActivationMode:()=>mode,
    select:type=>{history.reset();const s=type===null?null:{projectId:'project-1',formType:type};selection=s;return api.selectInspection(s);},
    emit:user=>{history.reset();selection=null;auth.currentUser=user;for(const o of [...observers])o.next(user);},
    disable:()=>{mode='disabled';return api.activationChanged();},close:()=>{history.reset();selection=null;return api.close();}};
}
