import {normalizeLinkedFieldPendingEntry} from './linked-field-submission-recovery.js';
// INACTIVE. Host calls reset synchronously on EVERY observed lifecycle change,
// increments revision (including A-B-A), then explicitly selects again.
// getContext returns {actorUid,projectId,formType,activation,revision}.
// render/clear must use the completion callbacks supported by the paired view.
// A queued selection may return false before its later guarded render completes.
// The dedicated injected workspace retains all server/Auth authority.
const fail=()=>{throw Error('FIELD_PENDING_UI_UNAVAILABLE');};
const PENDING=/^p_[0-9a-f]{64}(?![\s\S])/;
const FORMS=['harness-checklist','scissor-lift-inspection','scaffold-checklist',
  'decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist'];
function exact(v,keys){
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)fail();
  return Object.fromEntries(keys.map(k=>{
    const d=Object.getOwnPropertyDescriptor(v,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))fail();
    return [k,d.value];
  }));
}
function page(value,form,after){
  const p=exact(value,['items','nextAfter']),a=p.items;
  if(!Array.isArray(a)||Object.getPrototypeOf(a)!==Array.prototype||a.length>20||Reflect.ownKeys(a).length!==a.length+1)fail();
  let last=after;
  const items=Array.from({length:a.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(a,String(i));
    if(!d?.enumerable||!Object.hasOwn(d,'value'))fail();
    const r=exact(d.value,['pendingId','formType','createdAt']),t=exact(r.createdAt,['seconds','nanoseconds']);
    if(typeof r.pendingId!=='string'||!PENDING.test(r.pendingId)||(last!==null&&r.pendingId<=last)||r.formType!==form||
      !Number.isSafeInteger(t.seconds)||t.seconds<0||t.seconds>253402300799||
      !Number.isInteger(t.nanoseconds)||t.nanoseconds<0||t.nanoseconds>999999999)fail();
    last=r.pendingId;
    return Object.freeze({...r,createdAt:Object.freeze(t)});
  });
  if(p.nextAfter!==(items.length===20?last:null))fail();
  return Object.freeze({items:Object.freeze(items),nextAfter:p.nextAfter});
}
const result=status=>Object.freeze({status});
export function createLinkedFieldPendingController({workspace,getContext,render,clear}={}){
  if(!workspace||[getContext,render,clear].some(f=>typeof f!=='function'))fail();
  const ports={};
  for(const k of ['selectInspection','list','open','confirm','close']){
    const d=Object.getOwnPropertyDescriptor(workspace,k);
    if(!d||typeof d.value!=='function')fail();
    ports[k]=d.value.bind(workspace);
  }
  let generation=0,session=null,closed=false,closeResult=true,blocked=false;
  function context(){
    const c=exact(getContext(),['actorUid','projectId','formType','activation','revision']);
    if(typeof c.actorUid!=='string'||!/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/.test(c.actorUid)||
      typeof c.projectId!=='string'||!/^[A-Za-z0-9_-]{1,128}(?![\s\S])/.test(c.projectId)||
      !FORMS.includes(c.formType)||c.activation!=='enabled'||!Number.isSafeInteger(c.revision)||c.revision<0)fail();
    return Object.freeze(c);
  }
  function live(s){
    if(closed||session!==s||s.generation!==generation)return false;
    let c;try{c=context();}catch{return false;}
    return !closed&&session===s&&s.generation===generation&&
      Object.keys(c).every(k=>c[k]===s.context[k]);
  }
  function abandon(){
    if(session){session.request=null;session.page=Object.freeze({items:Object.freeze([]),nextAfter:null});session.view++;}
    session=null;
  }
  function fault(token){
    if(token!==generation)return;
    blocked=true;generation++;abandon();
  }
  function erase(token,recover=false,afterClear=()=>{}){
    let done=false;
    try{clear(()=>token===generation,()=>{
      if(token===generation){done=true;if(recover&&!closed)blocked=false;afterClear();}
    },()=>fault(token));}catch{fault(token);}
    return done&&token===generation;
  }
  function reset(){
    if(closed)return false;
    const token=++generation;abandon();
    if(!erase(token,true))return false;
    try{
      const ok=ports.selectInspection(null)===true;
      if(!ok)fault(token);
      return ok&&token===generation;
    }catch{fault(token);return false;}
  }
  function retire(s){
    if(session===s&&s.generation===generation)reset();
  }
  function paint(s,status){
    if(!live(s)){retire(s);return false;}
    const ticket=++s.view;s.ready=false;let committed=false;
    const valid=()=>session===s&&s.view===ticket&&live(s)&&session===s&&s.view===ticket;
    const action=fn=>()=>{if(valid()&&s.ready&&!s.busy)return fn();return Promise.resolve(result('ignored'));};
    const display=Object.freeze({status,items:s.page.items,nextAfter:s.page.nextAfter,
      opened:s.request!==null,busy:s.busy,
      actions:Object.freeze({
        list:action(()=>execute(s,'list',null)),
        next:action(()=>s.page.nextAfter===null?result('ignored'):execute(s,'list',s.page.nextAfter)),
        open:actionId=>{if(valid()&&!s.busy)return execute(s,'open',actionId);return Promise.resolve(result('ignored'));},
        confirm:action(()=>execute(s,'confirm')),
        reset:()=>{if(valid())return reset();return false;}
      })});
    try{render(display,valid,()=>{
      if(valid()){s.ready=true;committed=true;}
    },()=>{if(session===s&&s.view===ticket)fault(s.generation);});}
    catch{if(session===s&&s.view===ticket)fault(s.generation);return false;}
    if(!valid()){if(session===s&&s.view===ticket)retire(s);return false;}
    return committed;
  }
  async function execute(s,kind,value){
    if(!live(s)){retire(s);return result('ignored');}
    if(s.busy)return result('busy');
    if(blocked||!s.ready)return result('ignored');
    if(kind==='open'&&!s.page.items.some(r=>r.pendingId===value))return result('ignored');
    if(kind==='confirm'&&!s.request)return result('ignored');
    const request=s.request;
    s.busy=true;
    if(kind!=='confirm')s.request=null;
    if(!paint(s,'needs-verification'))return result('ignored');
    try{
      if(!live(s))return result('ignored');
      const reply=await ports[kind](kind==='confirm'?request:value);
      if(!live(s))return result('ignored');
      let status='needs-verification';
      if(kind==='list'){
        const decoded=page(reply,s.context.formType,value);
        if(!live(s))return result('ignored');
        s.page=decoded;
      }else if(kind==='open'){
        if(reply!==null){
          const decoded=normalizeLinkedFieldPendingEntry(reply);
          if(decoded.actorUid!==s.context.actorUid||decoded.request.projectId!==s.context.projectId||
            decoded.request.formType!==s.context.formType)fail();
          if(!live(s))return result('ignored');
          s.request=decoded.request;
        }
      }else{
        // The existing workspace validates the receipt and exact saved request.
        // Only its confirmed result may change this display state.
        const statusDescriptor=reply&&Object.getOwnPropertyDescriptor(reply,'status');
        if(!statusDescriptor||!Object.hasOwn(statusDescriptor,'value'))fail();
        if(statusDescriptor.value==='confirmed'){
          const r=exact(reply,['status','result']),v=exact(r.result,['status','submissionId','correlationId']);
          if(!['completed','completed-with-defects'].includes(v.status)||
            typeof v.submissionId!=='string'||!/^s_[0-9a-f]{64}(?![\s\S])/.test(v.submissionId)||
            v.correlationId!==request.correlationId)fail();
          status='confirmed';
        }else{
          const r=exact(reply,['status']);
          if(!['needs-verification','denied','ignored','busy'].includes(r.status))fail();
        }
      }
      if(!live(s))return result('ignored');
      s.busy=false;
      return paint(s,status)?result(status):result('ignored');
    }catch{
      if(!live(s))return result('ignored');
      s.busy=false;
      return paint(s,'needs-verification')?result('needs-verification'):result('ignored');
    }finally{
      // Old completions may neither unlock nor clear a newer session.
      if(session===s&&!live(s))retire(s);
    }
  }
  function selectInspection(){
    if(closed||blocked)return false;
    const token=++generation;abandon();
    erase(token,false,()=>{
      if(token!==generation||closed||blocked)return;
      try{
        const c=context();if(token!==generation||closed)return;
        if(ports.selectInspection(Object.freeze({projectId:c.projectId,formType:c.formType}))!==true||
          token!==generation||closed)return;
        const s={generation:token,context:c,busy:false,ready:false,view:0,request:null,
          page:Object.freeze({items:Object.freeze([]),nextAfter:null})};
        session=s;
        paint(s,'needs-verification');
      }catch{fault(token);}
    });
    return token===generation&&session?.generation===token&&session.ready&&live(session);
  }
  return Object.freeze({
    selectInspection,reset,
    list:()=>session?execute(session,'list',null):Promise.resolve(result('ignored')),
    next:()=>session&&session.page.nextAfter!==null?execute(session,'list',session.page.nextAfter):Promise.resolve(result('ignored')),
    open:id=>session?execute(session,'open',id):Promise.resolve(result('ignored')),
    confirm:()=>session?execute(session,'confirm'):Promise.resolve(result('ignored')),
    close(){
      if(closed)return closeResult;
      closed=true;closeResult=false;const token=++generation;abandon();
      const cleared=erase(token);
      try{closeResult=ports.close()===true&&cleared;}catch{closeResult=false;}
      return closeResult;
    }
  });
}
