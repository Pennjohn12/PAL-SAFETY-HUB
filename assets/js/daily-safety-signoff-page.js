import {createDailySafetySignoffWorkspace} from './daily-safety-signoff-workspace.js';
import {createDailySafetyCompletedOwnView} from './daily-safety-completed-own-view.js';

// Inactive host adapter. No SDK initialization, persistence, operation-key
// generation or automatic requests. The host supplies its existing capture and
// selection/activation subscriptions; this module is not mounted by any page.
export const PAL_DAILY_SAFETY_SIGNOFF_PAGE_MODE='disabled';
const owners=new WeakMap();
export function createDailySafetySignoffPage(v){
  const hasRecovery=v&&Object.hasOwn(v,'recoveryStore');
  const keys=['root','app','auth','onAuthStateChanged','getFunctions','httpsCallable','readActivationMode',
    'subscribeSelection','subscribeActivation','readSignature','readOperationIds',...(hasRecovery?['recoveryStore']:[])];
  if(!v||Object.getPrototypeOf(v)!==Object.prototype||Reflect.ownKeys(v).length!==keys.length||
    keys.some(k=>!Object.getOwnPropertyDescriptor(v,k)?.enumerable||!Object.hasOwn(Object.getOwnPropertyDescriptor(v,k),'value')))
    throw Error('DAILY_SIGNOFF_PAGE_UNAVAILABLE');
  v=Object.freeze({...v});const root=v.root,doc=root?.ownerDocument;
  if(root?.nodeType!==1||typeof root.replaceChildren!=='function'||typeof doc?.createElement!=='function'||owners.has(root)||
    keys.slice(3).filter(k=>k!=='recoveryStore').some(k=>typeof v[k]!=='function'))throw Error('DAILY_SIGNOFF_PAGE_UNAVAILABLE');
  const owner={};owners.set(root,owner);
  let closed=false,closeResult=false,initializing=true,epoch=0,busy=false,workspace=null,selection=null,loaded=false,signaturePending=false,completionPending=false;
  let completedView=null,completedAuth=null;
  const stops=[],buttons={},status=doc.createElement('p'),content=doc.createElement('pre'),controls=doc.createElement('div');
  status.setAttribute('role','status');status.setAttribute('aria-live','polite');
  const consent=doc.createElement('input');consent.type='checkbox';
  const consentLabel=doc.createElement('label');consentLabel.textContent='I have reviewed this unsigned revision and confirm my signature.';consentLabel.append(consent);
  const owned=()=>owners.get(root)===owner;
  const active=()=>{try{return !closed&&owned()&&v.readActivationMode()==='enabled';}catch{return false;}};
  function clear(){loaded=false;content.textContent='';consent.checked=false;}
  function refresh(){
    for(const b of Object.values(buttons))b.disabled=true;
    if(!active()||busy||!selection)return;
    buttons.open.disabled=false;buttons.sign.disabled=!loaded||signaturePending;
    buttons.finalize.disabled=completionPending||selection.slotId!=='supervisor';
    buttons.confirmSignature.disabled=!signaturePending;buttons.confirmCompletion.disabled=!completionPending;
    buttons.completed.disabled=!completedView||!completionPending||selection.slotId!=='supervisor';
  }
  function close(){
    if(closed)return !initializing&&closeResult;closed=true;++epoch;busy=false;selection=null;loaded=false;signaturePending=false;completionPending=false;
    let ok=owned();
    try{if(workspace&&workspace.close()!==true)ok=false;}catch{ok=false;}
    try{if(completedView&&completedView.close()!==true)ok=false;}catch{ok=false;}
    for(const stop of stops.splice(0)){try{if(stop()===false)ok=false;}catch{ok=false;}}
    if(owned()){
      try{clear();}catch{ok=false;try{root.replaceChildren();}catch{}}
      try{status.textContent='Signoff is closed. Reopen from the current account and revision.';}catch{ok=false;}
      for(const b of Object.values(buttons)){try{b.disabled=true;}catch{ok=false;}}
    }
    closeResult=ok&&owned();if(closeResult&&!initializing)owners.delete(root);return !initializing&&closeResult;
  }
  function selectRevision(value){
    if(!active()){close();return false;}++epoch;busy=false;signaturePending=false;completionPending=false;selection=null;
    try{
    clear();
    if(value!==null&&(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==4||
      !['projectId','revisionId','expectedRevisionFingerprint','slotId'].every(k=>{
        const d=Object.getOwnPropertyDescriptor(value,k);return d?.enumerable&&Object.hasOwn(d,'value');
      })||typeof value.slotId!=='string'||!/^(?:supervisor|attendee:(?:0|[1-9][0-9]{0,2}))(?![\s\S])/.test(value.slotId))){
      workspace.selectRevision(null);completedView?.selectRevision(null);refresh();return false;
    }
    const ok=workspace.selectRevision(value===null?null:{projectId:value.projectId,revisionId:value.revisionId,expectedRevisionFingerprint:value.expectedRevisionFingerprint});
    if(completedView&&!completedView.selectRevision(ok&&value?.slotId==='supervisor'?value:null))throw Error('DAILY_COMPLETED_VIEW_UNAVAILABLE');
    if(ok&&value!==null){
      selection=Object.freeze({...value});
      const saved=workspace.recoveryState();signaturePending=saved.signature;completionPending=saved.completion;
      if(saved.signature&&saved.signatureSlotId!==value.slotId)throw Error('DAILY_SIGNOFF_RECOVERY_SLOT_MISMATCH');
    }
    status.textContent=selection?(signaturePending||completionPending?'A prior operation needs read-only confirmation. Do not resend.':'Open your authorized revision before signing.'):'No revision selected.';refresh();return ok;
    }catch{close();return false;}
  }
  async function invoke(kind){
    if(!active()){close();return {status:'denied'};}if(busy||!selection)return {status:'ignored'};
    if(kind==='sign'&&(!loaded||signaturePending||consent.checked!==true))return {status:'denied'};
    if(kind==='finalize'&&selection.slotId!=='supervisor')return {status:'denied'};
    if(kind==='finalize'&&completionPending)return {status:'needs-verification'};
    if(kind==='completed'&&(!completedView||!completionPending||selection.slotId!=='supervisor'))return {status:'denied'};
    const token=epoch,s=selection;busy=true;
    const fresh=()=>active()&&epoch===token&&selection===s;
    try{
      refresh();
      let result;
      if(kind==='completed')result=await completedView.open();
      else if(kind==='open')result=await workspace.openSignoff({slotId:s.slotId});
      else if(kind==='confirmSignature'||kind==='confirmCompletion')result=await workspace[kind]();
      else {
        // IDs and signature capture are explicit host operations, never invented
        // or repeated after an ambiguous dispatch. Late capture cannot submit.
        const signature=kind==='sign'?await v.readSignature():null;if(!fresh())return {status:'ignored'};
        const ids=await v.readOperationIds(kind);if(!fresh())return {status:'ignored'};
        if(kind==='sign')signaturePending=true;else completionPending=true;
        result=await workspace[kind](kind==='sign'?{...ids,slotId:s.slotId,signature,confirmed:true}:ids);
      }
      if(!fresh())return {status:'ignored'};
      if(result.status==='denied'){close();return result;}
      status.textContent=result.status==='ready-for-signoff'?'Review the unsigned revision below.':
        result.status==='needs-verification'?'Outcome uncertain. Use read-only confirmation; do not resend.':
        result.status==='revision-completed'?'Revision completion confirmed.':
        result.status==='completed-own-revision'?'Completion verified. This is your authorized unsigned revision and completion receipt, not a signed original or a history listing.':
        result.status==='signature-recorded-awaiting-completion'?'Signature recorded. Completion is a separate explicit action.':
        'The requested signoff action is unavailable or held.';
      return result;
    }catch{close();return {status:'denied'};}
    finally{if(token===epoch){busy=false;try{if(!active())close();else refresh();}catch{close();}}}
  }
  for(const [kind,label] of [['open','Open my unsigned revision'],['sign','Sign reviewed revision'],['finalize','Finalize revision'],
    ['confirmSignature','Confirm signature (read only)'],['confirmCompletion','Confirm completion (read only)'],
    ['completed','Open my completed revision (read only)']]){
    const b=doc.createElement('button');b.type='button';b.textContent=label;b.disabled=true;
    b.addEventListener('click',()=>{if(!b.disabled)void invoke(kind);});buttons[kind]=b;controls.append(b);
  }
  root.replaceChildren(status,content,consentLabel,controls);
  try{
    if(!active()){close();return Object.freeze({selectRevision,close,activationChanged:close});}
    let initialAuth=true;
    if(hasRecovery)completedView=createDailySafetyCompletedOwnView({app:v.app,auth:v.auth,getFunctions:v.getFunctions,httpsCallable:v.httpsCallable,
      recoveryStore:v.recoveryStore,readActivationMode:v.readActivationMode,
      // Share the page's one existing Auth observation. Both clients receive
      // the same event before selection; no extra subscription or auto request.
      onAuthStateChanged:(auth,fn)=>{if(auth!==v.auth||completedAuth)throw Error('subscription');completedAuth=fn;
        return ()=>{completedAuth=null;return true;};},
      view:{clear:guard=>{if(!owned()||!guard())return false;clear();return guard()&&owned();},
        render:(value,guard)=>{if(!active()||!guard())return false;clear();
          content.textContent=JSON.stringify({view:'Authorized unsigned completed revision',form:value.formKey,revision:value.revisionId,
            document:value.documentData,completion:value.completion},null,2);
          return guard()&&active();}}});
    workspace=createDailySafetySignoffWorkspace({app:v.app,auth:v.auth,getFunctions:v.getFunctions,httpsCallable:v.httpsCallable,
      ...(hasRecovery?{recoveryStore:v.recoveryStore}:{}),
      readActivationMode:v.readActivationMode,onAuthStateChanged:(auth,fn,error)=>{const stop=v.onAuthStateChanged(auth,user=>{
        if(closed||!owned())return;
        // Every Auth event invalidates the page-side asynchronous capture, even
        // same UID refreshes. Workspace independently rechecks current authority.
        ++epoch;busy=false;selection=null;signaturePending=false;completionPending=false;
        try{clear();fn(user);completedAuth?.(user);if(!initialAuth)status.textContent='Account changed. Select the current revision again.';initialAuth=false;refresh();}
        catch{close();}
      },()=>{if(closed||!owned())return;close();error?.();});
        if(typeof stop!=='function')throw Error('subscription');return ()=>{if(stop()===false)throw Error('unsubscribe failed');};
      },view:{clear:guard=>{if(!owned()||!guard())return false;clear();return true;},
        render:(value,guard)=>{if(!active()||!guard())return false;
          if(value.status==='ready-for-signoff'){content.textContent=JSON.stringify({form:value.formKey,slot:value.slotId,revision:value.revisionId,document:value.documentData},null,2);loaded=true;}
          else clear();return guard()&&active();}}});
    if(closed){try{if(workspace.close()!==true)closeResult=false;}catch{closeResult=false;}
      return Object.freeze({selectRevision,close,activationChanged:close});}
    for(const subscribe of [()=>v.subscribeSelection(selectRevision),()=>v.subscribeActivation(close)]){
      const stop=subscribe();if(typeof stop!=='function')throw Error('subscription');
      if(closed){try{if(stop()===false)closeResult=false;}catch{closeResult=false;}break;}
      stops.push(stop);
    }
    refresh();
  }catch{close();closeResult=false;throw Error('DAILY_SIGNOFF_PAGE_UNAVAILABLE');}
  finally{initializing=false;if(closed&&closeResult&&owned())owners.delete(root);}
  return Object.freeze({selectRevision,close,activationChanged:close});
}
