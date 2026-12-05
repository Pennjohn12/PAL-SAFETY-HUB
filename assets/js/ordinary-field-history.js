import {canUseLegacyFieldForm} from './legacy-field-form-boundary.js';
export const PAL_ORDINARY_FIELD_HISTORY_MODE='disabled';
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const TYPES=new Set(['harness-checklist','scissor-lift-inspection','scaffold-checklist',
  'decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist',
  'daily-safety-meeting','ai-daily-safety','weekly-toolbox-talk','jha-fireproofing','jha-uploaded']);
const unavailable=()=>{throw Error('ORDINARY_HISTORY_UNAVAILABLE');};
function exact(v,keys){
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return unavailable();
  return Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(v,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return unavailable();return[k,d.value];}));
}
function selection(v){
  const r=exact(v,['scope','projectId','collection']);
  if(!['fieldForms','reports'].includes(r.collection)||!['project','office'].includes(r.scope)
    ||(r.scope==='office'?r.projectId!==null:typeof r.projectId!=='string'||!ID.test(r.projectId)))return unavailable();
  return Object.freeze(r);
}
function metadata(row){
  const r=exact(row,['id','projectId','collection','formKey','formTitle','submittedAt']);
  if(typeof r.id!=='string'||!ID.test(r.id)||typeof r.projectId!=='string'||!ID.test(r.projectId)
    ||!['fieldForms','reports'].includes(r.collection)||typeof r.formKey!=='string'||r.formKey.length>128
    ||typeof r.formTitle!=='string'||r.formTitle.length>160||typeof r.submittedAt!=='string'||r.submittedAt.length>80
    ||!canUseLegacyFieldForm(r)||!(r.collection==='reports'?r.formKey==='daily-report':TYPES.has(r.formKey))
    ||[r.formKey,r.formTitle].some(value=>['dailypayroll','weeklypayroll','expensereport'].includes(value.toLowerCase().replace(/[^a-z0-9]/g,''))))return unavailable();
  return Object.freeze(r);
}
// Uses caller's existing Firebase imports. No SDK import/init, new page hook,
// automatic list/detail/pagination/retry, raw Firestore fallback or authority.
export function createOrdinaryFieldHistory(options){
  const v=exact(options,['app','auth','onAuthStateChanged','getFunctions','httpsCallable','readActivationMode','view']);
  let epoch=0,actor=null,selected=null,closed=false,unsubscribe=null,ports=null,closeResult=false;
  const mode=()=>!closed&&v.readActivationMode()==='enabled'&&v.app?.options?.projectId==='pal-safety-hub-staging';
  const live=()=>{const uid=v.auth?.currentUser?.uid;if(typeof uid!=='string'||!UID.test(uid))return unavailable();return uid;};
  function clear(){const token=++epoch;selected=null;try{v.view.clear();}catch{return false;}return token===epoch;}
  function reset(){return closed?false:clear();}
  function close(){
    if(closed)return closeResult;
    // Retire before calling view/Auth ports. Late actions, repeated close and
    // callbacks retained by an observer must never erase a replacement view.
    closed=true;actor=null;const stop=unsubscribe;unsubscribe=null;
    const cleared=clear();let stopped=true;
    try{stop?.();}catch{stopped=false;}
    closeResult=cleared&&stopped;
    return closeResult;
  }
  function current(token,uid){const enabled=mode(),actual=live();return token===epoch&&enabled&&actor===uid&&actual===uid;}
  function changed(user){if(closed)return;actor=null;const token=epoch+1,cleared=clear();
    try{const uid=live();if(cleared&&user?.uid===uid&&token===epoch&&mode())actor=uid;}catch{}}
  async function invoke(kind,value){
    if(closed)return Object.freeze({status:'unavailable'});
    const token=++epoch;let uid;
    try{
      uid=live();if(!selected||actor!==uid||!current(token,uid)||!ports)return unavailable();
      const pick=selected;
      const request=kind==='list'?{...pick,cursor:value}:exact(value,['projectId','collection','id']);
      if(kind==='list'&&value!==null&&(typeof value!=='string'||value.length>2048))return unavailable();
      if(kind==='get'&&(typeof request.id!=='string'||!ID.test(request.id)||typeof request.projectId!=='string'||!ID.test(request.projectId)
        ||request.collection!==pick.collection||pick.scope==='project'&&request.projectId!==pick.projectId))return unavailable();
      const reply=await ports[kind](request);if(!current(token,uid))return unavailable();
      if(kind==='list'){
        const data=exact(reply?.data,['items','nextCursor']);
        if(!Array.isArray(data.items)||data.items.length>20||data.nextCursor!==null&&(typeof data.nextCursor!=='string'||data.nextCursor.length>2048))return unavailable();
        const rows=data.items.map(metadata),seen=new Set();
        for(const row of rows){const key=row.projectId+'/'+row.id;
          if(row.collection!==pick.collection||pick.scope==='project'&&row.projectId!==pick.projectId||seen.has(key))return unavailable();seen.add(key);}
        if(!current(token,uid))return unavailable();
        if(v.view.renderList(Object.freeze(rows),data.nextCursor)===false)return Object.freeze({status:'stale'});
      }else{
        const data=exact(reply?.data,['id','projectId','collection','formKey','formTitle','submittedAt','documentData']);
        const {documentData,...info}=data,row=metadata(info);
        if(row.id!==request.id||row.projectId!==request.projectId||row.collection!==request.collection)return unavailable();
        const json=JSON.stringify(documentData);if(typeof json!=='string'||new TextEncoder().encode(json).length>150000)return unavailable();
        if(!current(token,uid))return unavailable();
        if(v.view.renderRecord(Object.freeze({...row,documentData:JSON.parse(json)}))===false)return Object.freeze({status:'stale'});
      }
      if(!current(token,uid))return unavailable();return Object.freeze({status:'loaded'});
    }catch{
      if(token===epoch&&reset()){try{v.view.unavailable();}catch{}}
      return Object.freeze({status:'unavailable'});
    }
  }
  try{
    if(mode()){
      const functions=v.getFunctions(v.app,'us-central1');if(!mode())return unavailable();
      ports={list:v.httpsCallable(functions,'listOrdinaryFieldHistoryV1'),get:v.httpsCallable(functions,'getOrdinaryFieldRecordV1')};
      if(!mode()||Object.values(ports).some(fn=>typeof fn!=='function'))return unavailable();Object.freeze(ports);
      unsubscribe=v.onAuthStateChanged(v.auth,changed,()=>changed(null));if(typeof unsubscribe!=='function')return unavailable();
    }
  }catch{close();}
  return Object.freeze({
    select(value){if(closed)return false;const token=++epoch;selected=null;try{v.view.clear();
      const uid=live(),r=selection(value);if(!current(token,uid))return false;selected=r;return true;
    }catch{return false;}},
    list:(cursor=null)=>invoke('list',cursor),open:value=>invoke('get',value),reset,
    close
  });
}

// Literal text-only renderer; detached buttons invalidate on every render/clear.
export function createOrdinaryFieldHistoryDomView({root,onOpen,onMore}){
  let generation=0;const document=root.ownerDocument;
  function clear(){++generation;root.replaceChildren();}
  function text(parent,tag,value){const node=document.createElement(tag);node.textContent=value;parent.appendChild(node);return node;}
  return Object.freeze({clear,
    unavailable(){const token=++generation;root.replaceChildren();if(token!==generation)return;
      const block=document.createElement('p');block.textContent='Ordinary history is unavailable. No legacy fallback was used.';
      if(token===generation)root.replaceChildren(block);},
    renderList(rows,cursor){
      const token=++generation;try{root.replaceChildren();if(token!==generation)return false;
      const block=document.createElement('section');
      text(block,'p','Loaded page only. Incidents, payroll, expenses and protected records use their separate controlled workflows.');
      function button(label,action){const b=text(block,'button',label);b.type='button';let used=false;
        b.onclick=()=>{if(used||token!==generation)return;used=true;b.disabled=true;action();};}
      for(const row of rows)button(row.formTitle||row.formKey,()=>onOpen({id:row.id,projectId:row.projectId,collection:row.collection}));
      if(cursor!==null)button('More records',()=>onMore(cursor));
      if(token!==generation)return false;root.replaceChildren(block);return token===generation;
      }catch{if(token!==generation)return false;throw Error('ORDINARY_HISTORY_RENDER_FAILED');}
    },
    renderRecord(row){const token=++generation;try{root.replaceChildren();if(token!==generation)return false;
      const block=document.createElement('section');text(block,'h3',row.formTitle);text(block,'pre',JSON.stringify(row.documentData,null,2));
      if(token!==generation)return false;root.replaceChildren(block);return token===generation;
      }catch{if(token!==generation)return false;throw Error('ORDINARY_HISTORY_RENDER_FAILED');}}
  });
}
