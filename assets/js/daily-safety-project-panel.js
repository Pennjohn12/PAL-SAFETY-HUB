import {createDailySafetyProjectRevision} from './daily-safety-project-revision.js';
import {createDailySafetySignoffPage} from './daily-safety-signoff-page.js';

// Prepared current-app composition. Its host remains literally disabled. No SDK
// import, sign-in, automatic write, legacy mutation or signature persistence.
export const PAL_DAILY_SAFETY_PROJECT_PANEL_MODE='disabled';
const fields=['project_name','date','trade','foreman','items_discussed','tasks_locations','hazard1','control1','hazard2','control2',
  'inspection_hazards','meeting_time','speaker_print_name','supervisor_printed_name','equipment','conditions','foreman_hazard_focus','work_description','notes'];
const owners=new WeakMap(),ID=/^[A-Za-z0-9_-]{1,128}$/;
export function createDailySafetyProjectPanel(options){
  const optional=options&&Object.hasOwn(options,'recoveryStore');
  const authoringRecovery=options&&Object.hasOwn(options,'authoringRecoveryStore');
  const keys=['root','app','auth','onAuthStateChanged','getFunctions','httpsCallable','readActivationMode','readContext','readOriginals','subscribeContext','readOperationIds',...(optional?['recoveryStore']:[]),...(authoringRecovery?['authoringRecoveryStore']:[])];
  if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==keys.length||keys.some(k=>{
    const d=Object.getOwnPropertyDescriptor(options,k);return !d?.enumerable||!Object.hasOwn(d,'value');}))throw Error('DAILY_PROJECT_PANEL_UNAVAILABLE');
  const v=Object.freeze({...options}),root=v.root,doc=root?.ownerDocument;
  if(root?.nodeType!==1||typeof root.replaceChildren!=='function'||typeof doc?.createElement!=='function'||owners.has(root)||
    keys.slice(3).filter(k=>!['recoveryStore','authoringRecoveryStore'].includes(k)).some(k=>typeof v[k]!=='function'))throw Error('DAILY_PROJECT_PANEL_UNAVAILABLE');
  const owner={};owners.set(root,owner);
  let closed=false,initializing=true,closeResult=false,controller=null,signoff=null,stopContext=null,busy=false,epoch=0,signoffEpoch=0,controllerAuthReady=false;
  let allowed=new Set(),base=null,boundContext=null;const inputs=new Map();
  const heading=doc.createElement('h4'),status=doc.createElement('p'),select=doc.createElement('select'),editor=doc.createElement('div');
  const controls=doc.createElement('div'),signatureLabel=doc.createElement('label'),signature=doc.createElement('input'),signoffRoot=doc.createElement('section');
  heading.textContent='Revise a signed daily safety sheet';status.setAttribute('role','status');status.setAttribute('aria-live','polite');
  select.setAttribute('aria-label','Signed original');signature.type='text';signature.maxLength=300;signature.autocomplete='off';
  signature.setAttribute('aria-label','Fresh supervisor signature');signatureLabel.textContent='Fresh supervisor signature (enter only after reviewing the new unsigned revision)';signatureLabel.append(signature);
  const buttons={};
  const owned=()=>owners.get(root)===owner;
  const contextKeys=['actorUid','projectId','authGeneration','projectGeneration'];
  const active=()=>{try{if(closed||!owned()||!boundContext||v.readActivationMode()!=='enabled')return false;
    const now=v.readContext();return contextKeys.every(k=>now?.[k]===boundContext[k])&&v.auth.currentUser?.uid===boundContext.actorUid&&!closed&&owned();
  }catch{return false;}};
  const readMode=()=>{if(active())return 'enabled';signature.value='';return 'disabled';};
  function stopSignoff(){++signoffEpoch;let ok=true;const previous=signoff;signoff=null;signature.value='';
    try{if(previous&&previous.close()!==true)ok=false;}catch{ok=false;}
    try{signoffRoot.replaceChildren();}catch{ok=false;}return ok;
  }
  function clear(guard=()=>true){if(!owned()||!guard())return false;
    const ok=stopSignoff();base=null;inputs.clear();editor.replaceChildren();signature.value='';return ok&&guard()&&owned();}
  function close(){if(closed)return !initializing&&closeResult;closed=true;++epoch;busy=false;
    let ok=owned();try{if(controller&&controller.close()!==true)ok=false;}catch{ok=false;}
    if(!stopSignoff())ok=false;
    const stop=stopContext;stopContext=null;try{if(stop&&stop()===false)ok=false;}catch{ok=false;}
    try{if(owned()){base=null;inputs.clear();allowed.clear();signature.value='';root.replaceChildren();}}catch{ok=false;}
    closeResult=ok&&owned();if(closeResult&&!initializing)owners.delete(root);return !initializing&&closeResult;
  }
  function refresh(){for(const b of Object.values(buttons))b.disabled=true;select.disabled=true;signature.disabled=true;
    if(!active()||busy||!controllerAuthReady)return;
    const state=controller?.state();select.disabled=false;buttons.refresh.disabled=false;
    buttons.load.disabled=!allowed.has(select.value);buttons.create.disabled=!base||state?.pending===true;
    buttons.confirm.disabled=state?.pending!==true;signature.disabled=!signoff;
  }
  function renderBase(value,guard){if(!active()||!guard())return false;
    base=value;editor.replaceChildren();inputs.clear();
    for(const key of [...fields,'languages']){
      const label=doc.createElement('label'),input=doc.createElement('textarea');label.textContent=key.replaceAll('_',' ');
      input.setAttribute('aria-label',key);input.maxLength=key==='languages'?971:16000;
      input.value=key==='languages'?(value.documentData.languages??[]).join('\n'):(value.documentData[key]??'');
      label.append(input);editor.append(label);inputs.set(key,input);
    }
    status.textContent='Edit the unsigned copy. The signed original will not be overwritten. Crew identity and signatures cannot be changed here.';
    return guard()&&active();
  }
  function callFactory(functions,name){const call=v.httpsCallable(functions,name);return async data=>{
    if(name==='getMyDailySafetySignoffV1')signature.value='';return call(data);
  };}
  function onRevision(selection,guard){if(!active()||!guard()||!stopSignoff())return false;
    const childEpoch=signoffEpoch;let authReady=false,selectionListener=null,delivered=false,retired=false,deliveryFailed=false;
    const childCurrent=()=>!retired&&childEpoch===signoffEpoch&&active()&&guard();
    function deliver(){if(!authReady||!selectionListener||delivered||!childCurrent())return;
      delivered=true;if(selectionListener(selection)!==true){deliveryFailed=true;close();}}
    const candidate=createDailySafetySignoffPage({root:signoffRoot,app:v.app,auth:v.auth,onAuthStateChanged:(auth,fn,error)=>{
      let initial=true;const stop=v.onAuthStateChanged(auth,user=>{
        if(!childCurrent())return;if(!initial){close();return;}initial=false;
        fn(user);if(!childCurrent())return;authReady=true;deliver();
      },()=>{if(!childCurrent())return;close();error?.();});
      if(typeof stop!=='function')throw Error('DAILY_PROJECT_PANEL_UNAVAILABLE');
      return ()=>{retired=true;return stop();};
    },
      getFunctions:v.getFunctions,httpsCallable:callFactory,readActivationMode:readMode,
      subscribeSelection:fn=>{selectionListener=fn;deliver();return ()=>{selectionListener=null;return true;};},subscribeActivation:()=>()=>true,
      readSignature:()=>{if(!active()||!guard())throw Error('DAILY_PROJECT_PANEL_UNAVAILABLE');
        const text=signature.value;signature.value='';if(typeof text!=='string'||!text.trim()||text.length>300)throw Error('FRESH_SIGNATURE_REQUIRED');return text;},
      readOperationIds:v.readOperationIds,...(optional?{recoveryStore:v.recoveryStore}:{})});
    if(!childCurrent()||deliveryFailed){candidate.close();return false;}signoff=candidate;
    status.textContent='Revision created. Open and review your authorized unsigned revision below, then enter a fresh supervisor signature. Other required crew signoffs remain separate.';
    return active()&&guard();
  }
  function refreshOriginals(){if(!active()||busy)return false;
    try{++epoch;if(controller&&!controller.selectOriginal(null))throw Error();if(!clear())throw Error();
      const rows=v.readOriginals();if(!Array.isArray(rows)||rows.length>500)throw Error();
      allowed=new Set();select.replaceChildren();const placeholder=doc.createElement('option');placeholder.value='';placeholder.textContent='Select a signed original';select.append(placeholder);
      for(const row of rows){if(!row||Reflect.ownKeys(row).length!==2||typeof row.id!=='string'||!ID.test(row.id)||typeof row.label!=='string'||row.label.length>300||allowed.has(row.id))throw Error();
        allowed.add(row.id);const option=doc.createElement('option');option.value=row.id;option.textContent=row.label;select.append(option);}
      select.value='';status.textContent='Choose an original, then explicitly load its authorized unsigned copy.';refresh();return true;
    }catch{close();return false;}
  }
  function changes(){const result={};for(const [key,input]of inputs){const value=key==='languages'?input.value.split('\n').filter(s=>s.length):input.value;
    if(JSON.stringify(value)!==JSON.stringify(base.documentData[key]??(key==='languages'?[]:'')))result[key]=value;}
    if(!Object.keys(result).length)throw Error('NO_CHANGES');return result;
  }
  async function invoke(kind){if(!active()||busy)return;busy=true;const token=epoch;
    try{refresh();const result=await (kind==='load'?controller.loadBase():kind==='create'?controller.create(changes()):controller.confirm());
      if(!active()||token!==epoch)return;
      if(result?.status==='needs-verification')status.textContent='The result is uncertain. Use read-only confirmation. Do not resend or reload to start another request.';
      else if(result?.status==='revision-created-signoff-unavailable'||result?.status==='held-unresolved-signer')status.textContent='The revision exists, but your supervisor signoff is unavailable. Do not create another revision. An authorized signer must continue.';
      else if(result?.status==='denied')status.textContent='This action is unavailable for the current account and original.';
    }catch{if(active()&&token===epoch)status.textContent='No action completed. Check the selected original and edited fields.';}
    finally{if(token===epoch){busy=false;refresh();}}
  }
  for(const [key,text]of [['refresh','Refresh originals'],['load','Load unsigned copy'],['create','Create new revision'],['confirm','Confirm creation (read only)']]){
    const button=doc.createElement('button');button.type='button';button.textContent=text;buttons[key]=button;controls.append(button);
    button.addEventListener('click',()=>{if(!button.disabled){if(key==='refresh')refreshOriginals();else void invoke(key);}});
  }
  select.addEventListener('change',()=>{if(!active()||busy)return;try{++epoch;if(!clear()||!controller.selectOriginal(allowed.has(select.value)?select.value:null))throw Error();refresh();}catch{close();}});
  root.replaceChildren(heading,status,select,controls,editor,signatureLabel,signoffRoot);
  try{
    if(v.readActivationMode()==='enabled'){
      const c=v.readContext();if(!c||Reflect.ownKeys(c).length!==4||contextKeys.some(k=>{const d=Object.getOwnPropertyDescriptor(c,k);return !d?.enumerable||!Object.hasOwn(d,'value');})||
        typeof c.actorUid!=='string'||typeof c.projectId!=='string'||!Number.isSafeInteger(c.authGeneration)||c.authGeneration<0||!Number.isSafeInteger(c.projectGeneration)||c.projectGeneration<0)throw Error();
      boundContext=Object.freeze({...c});
    }
    if(!active()){close();return Object.freeze({refreshOriginals,close});}
    controller=createDailySafetyProjectRevision({app:v.app,auth:v.auth,onAuthStateChanged:(auth,fn,error)=>{
      let initial=true;return v.onAuthStateChanged(auth,user=>{if(closed)return;if(!initial){close();return;}initial=false;fn(user);
        if(!active())return;controllerAuthReady=true;if(controller)refresh();},()=>{close();error?.();});
    },getFunctions:v.getFunctions,
      httpsCallable:callFactory,readActivationMode:readMode,readContext:v.readContext,readOperationIds:v.readOperationIds,clear,renderBase,onRevision,
      ...(authoringRecovery?{authoringRecoveryStore:v.authoringRecoveryStore}:{})});
    if(closed){if(controller.close()!==true)closeResult=false;return Object.freeze({refreshOriginals,close});}
    const stop=v.subscribeContext(()=>close());if(typeof stop!=='function')throw Error();
    if(closed){try{if(stop()===false)closeResult=false;}catch{closeResult=false;}}else{stopContext=stop;refreshOriginals();}
  }catch{close();closeResult=false;throw Error('DAILY_PROJECT_PANEL_UNAVAILABLE');}
  finally{initializing=false;if(closed&&closeResult&&owned())owners.delete(root);}
  return Object.freeze({refreshOriginals,close});
}
