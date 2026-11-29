import {createLinkedFieldHistoryAuthBoundary} from './linked-field-history-auth-boundary.js';
import {createLinkedFieldHistorySdkPorts} from './linked-field-history-sdk-ports.js';
import {createLinkedFieldHistoryCatalogDomView} from './linked-field-history-catalog-dom-view.js';
import {createLinkedFieldHistoryDomView} from './linked-field-history-dom-view.js';
import {createIncidentReviewerStatusSdkPort} from './incident-reviewer-status-sdk-port.js';
import {createIncidentReviewerPanel} from './incident-reviewer-panel.js';
import {createLinkedFieldPendingPanel} from './linked-field-pending-panel.js';

// Release gate, NOT a query/storage/window toggle. Local page wiring is not
// activation approval. Existing server exports/source are still disabled.
export const PAL_LINKED_FIELD_HISTORY_MODE='disabled';
const fail=()=>{throw Error('FIELD_HISTORY_PAGE_UNAVAILABLE');};
export function createLinkedFieldHistoryPage(options){
  const keys=['root','app','auth','onAuthStateChanged','getFunctions','httpsCallable','readActivationMode'];
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return fail();
  const v=Object.freeze(Object.fromEntries(keys.map(key=>{
    const d=Object.getOwnPropertyDescriptor(options,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];
  })));
  const root=v.root,document=root?.ownerDocument;
  if(root?.nodeType!==1||typeof root.replaceChildren!=='function'||typeof document?.createElement!=='function'||
    ['onAuthStateChanged','getFunctions','httpsCallable','readActivationMode'].some(k=>typeof v[k]!=='function'))return fail();
  let closed=false,epoch=0,boundary=null,reviewerPanel=null,reviewerProject=null,pendingPanel=null;const buttons=[];
  const status=document.createElement('p'),catalogRoot=document.createElement('div'),detailRoot=document.createElement('div'),reviewerRoot=document.createElement('section');
  status.setAttribute('role','status');status.setAttribute('aria-live','polite');
  const controls=document.createElement('div');
  const pendingRoot=document.createElement('section');
  const recordView=createLinkedFieldHistoryDomView(detailRoot);
  const catalogView=createLinkedFieldHistoryCatalogDomView({root:catalogRoot,
    onSelect:id=>invoke(()=>boundary.open(id)),onNext:request=>invoke(()=>boundary.list(request.scope,request.after))});
  const clearViews=()=>{recordView.clear();catalogView.clear();};
  function ready(){return !closed&&v.readActivationMode()==='enabled'&&v.app?.options?.projectId==='pal-safety-hub-staging';}
  function stop(){
    ++epoch;closed=true;
    reviewerProject=null;try{reviewerPanel?.close();}catch{}
    try{pendingPanel?.close();}catch{}
    for(const button of buttons)button.disabled=true;
    try{boundary?.close();}catch{}
    for(const view of [recordView,catalogView]){try{view.clear();}catch{}}
    status.textContent='Secure history is unavailable.';
  }
  async function invoke(action){
    const token=++epoch;
    try{
      if(!ready()||!boundary){stop();return Object.freeze({status:'denied'});}
      status.textContent='Loading secure history…';
      const result=await action();
      if(token!==epoch||closed)return Object.freeze({status:'ignored'});
      if(!ready()){stop();return Object.freeze({status:'denied'});}
      status.textContent=result?.status==='loaded'?'Secure history loaded.':
        result?.status==='ignored'?'Selection changed. Choose a history view again.':'Secure history is unavailable.';
      return result;
    }catch{
      if(token!==epoch||closed)return Object.freeze({status:'ignored'});
      stop();return Object.freeze({status:'denied'});
    }
  }
  for(const [scope,label] of [['mine','My linked forms'],['project-completed','Completed project inspections'],['incident-review','Incidents assigned to me']]){
    const button=document.createElement('button');button.type='button';button.textContent=label;button.disabled=true;
    button.addEventListener('click',()=>{void invoke(()=>boundary.list(scope,null));});buttons.push(button);controls.append(button);
  }
  const note=document.createElement('p');
  note.textContent='Older incidents without verified ownership are not available here. Access is checked by the server for each request; a role or email does not grant incident access.';
  root.replaceChildren(status,controls,note,catalogRoot,detailRoot,reviewerRoot,pendingRoot);
  try{
    if(ready()){
      const callables=createLinkedFieldHistorySdkPorts({app:v.app,getFunctions:v.getFunctions,httpsCallable:v.httpsCallable,readActivationMode:v.readActivationMode});
      const statusPort=createIncidentReviewerStatusSdkPort({app:v.app,getFunctions:v.getFunctions,httpsCallable:v.httpsCallable,readActivationMode:v.readActivationMode});
      reviewerPanel=createIncidentReviewerPanel({root:reviewerRoot,readActivationMode:v.readActivationMode,
        getContext(){if(!ready()||reviewerProject===null)return fail();return {actorUid:v.auth.currentUser?.uid,projectId:reviewerProject};},
        callables:{getIncidentReviewerAssignmentStatusV1:statusPort.getStatus,changeIncidentReviewerV1:callables.changeIncidentReviewerV1}});
      const observe=(auth,changed,error)=>v.onAuthStateChanged(auth,user=>{
        const token=++epoch;for(const button of buttons)button.disabled=true;
        if(pendingPanel&&!pendingPanel.selectProject(null)){stop();return;}
        reviewerProject=null;const cleared=reviewerPanel.reset();if(closed||token!==epoch)return;
        if(!cleared){stop();return;}
        changed(user);if(closed||token!==epoch)return;status.textContent='Open a project, then choose a secure history view.';
      },()=>{
        const token=++epoch;for(const button of buttons)button.disabled=true;
        if(pendingPanel&&!pendingPanel.selectProject(null)){stop();return;}
        reviewerProject=null;const cleared=reviewerPanel.reset();if(closed||token!==epoch)return;
        if(!cleared){stop();return;}
        error();if(closed||token!==epoch)return;status.textContent='Secure history is unavailable.';
      });
      boundary=createLinkedFieldHistoryAuthBoundary({auth:v.auth,onAuthStateChanged:observe,callables,
        catalogView,recordView,readActivationMode:v.readActivationMode});
      pendingPanel=createLinkedFieldPendingPanel({root:pendingRoot,app:v.app,auth:v.auth,onAuthStateChanged:v.onAuthStateChanged,
        getFunctions:v.getFunctions,httpsCallable:v.httpsCallable,readActivationMode:v.readActivationMode});
      status.textContent='Open a project, then choose a secure history view.';
    }else status.textContent='Secure history is not active. No secure-history request has been made.';
  }catch{stop();}
  return Object.freeze({
    selectProject(value){
      const token=++epoch;for(const button of buttons)button.disabled=true;
      reviewerProject=null;
      try{
        if(pendingPanel&&!pendingPanel.selectProject(null)){stop();return false;}
        if(closed||token!==epoch)return false;
        const cleared=!reviewerPanel||reviewerPanel.reset();if(closed||token!==epoch)return false;
        if(!cleared){stop();return false;}
        clearViews();if(closed||token!==epoch)return false;
        if(!ready()||!boundary){if(boundary)stop();return false;}
        const selected=boundary.selectProject(value);
        if(closed||token!==epoch)return false;
        if(selected&&pendingPanel&&!pendingPanel.selectProject(value)){stop();return false;}
        if(closed||token!==epoch)return false;
        reviewerProject=selected?value:null;
        const active=selected&&value!==null;
        for(const button of buttons)button.disabled=!active;
        status.textContent=active?'Choose a secure history view.':'Open a project to use secure history.';
        return selected;
      }catch{if(!closed&&token===epoch)stop();return false;}
    },
    activationChanged:stop,
    close(){if(closed)return;stop();}
  });
}
