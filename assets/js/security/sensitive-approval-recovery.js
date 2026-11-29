// INACTIVE, memory-only explicit approval recovery. No SDK/storage/import side effects.
// Inspection writes an audit event on the server; it is never an automatic retry.
const ID=/^[A-Za-z0-9_-]{1,180}$/;
const UID=/^[A-Za-z0-9_:-]{1,128}$/;
const fail=()=>{throw Error('Approval recovery unavailable.');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)fail();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))fail();return [key,d.value];}));
}
const valid=(value,re)=>typeof value==='string'&&!/[\r\n\0]/.test(value)&&re.test(value);
const messages=Object.freeze({
  pending:'Independent approval is still pending. No download was requested.',
  approved:'Approval was observed. Refresh protected file status before a separate explicit download request.',
  consumed:'This approval was consumed. That does not confirm file delivery. No download was retried.',
  expired:'This approval has expired. No new approval or download was requested.'
});
export function createSensitiveApprovalRecovery({captureContext,inspect,publish}){
  if([captureContext,inspect,publish].some(fn=>typeof fn!=='function'))fail();
  let epoch=0,receipt=null,pending=null;
  const issued=new WeakMap();
  const current=c=>{try{return c.current()===true;}catch{return false;}};
  function clear(){++epoch;receipt=null;}
  function show(phase,message,extra={}){const result=Object.freeze({phase,message,...extra});try{publish(result);}catch{}return result;}
  function context(){
    const c=exact(captureContext(),['uid','projectId','intakeId','purpose','current']);
    if(!valid(c.uid,UID)||!valid(c.projectId,ID)||!valid(c.intakeId,ID)||typeof c.purpose!=='string'
      ||c.purpose.trim().length<12||c.purpose.length>240||/[\r\n\0]/.test(c.purpose)||typeof c.current!=='function'||!current(c))fail();
    return Object.freeze(c);
  }
  function begin(path){
    try{
      const c=context();
      if(!valid(path,/^quarantine\/newHireIntakes\/[A-Za-z0-9_-]{1,180}\/payrollIdUploads\/[A-Za-z0-9_-]{1,180}\.[A-Za-z0-9]{1,10}$/)
        ||!path.startsWith('quarantine/newHireIntakes/'+c.intakeId+'/payrollIdUploads/'))fail();
      // Preserve a known receipt only for this exact live context/object. A new
      // download may lose its acknowledgement; the previous ID stays meaningful.
      if(receipt&&(!current(receipt.context)||receipt.path!==path||['uid','projectId','intakeId','purpose'].some(k=>receipt.context[k]!==c[k])))receipt=null;
      const ticket=Object.freeze({});issued.set(ticket,{context:c,path,epoch:++epoch});return ticket;
    }catch{clear();return null;}
  }
  function acknowledge(ticket,response){
    const known=issued.get(ticket);if(!known)return false;issued.delete(ticket);
    if(known.epoch!==epoch||!current(known.context))return false;
    try{
      // Caller supplies the acknowledged pending receipt, never a queue guess.
      const r=exact(response,['status','approvalId']);
      if(r.status!=='approval-required'||!valid(r.approvalId,ID))fail();
      receipt=Object.freeze({...known,approvalId:r.approvalId});return true;
    }catch{return false;}
  }
  async function recover(){
    if(pending)return;
    const saved=receipt;
    if(!saved||!current(saved.context)){clear();return show('unconfirmed','No current acknowledged approval ID is available. Ask PAL Office to reconcile it; no request was resent.');}
    const token=++epoch,operation={};pending=operation;
    const live=()=>token===epoch&&receipt===saved&&current(saved.context);
    try{
      const c=saved.context;
      const data=Object.freeze({approvalId:saved.approvalId,intakeId:c.intakeId,path:saved.path,purpose:c.purpose});
      if(!live())return;
      const raw=await inspect(data,live);
      if(!live())return;
      const result=exact(raw,['status','approvalId','state','downloadAuthorized','deliveryConfirmed']);
      if(result.status!=='observed'||result.approvalId!==saved.approvalId||typeof result.state!=='string'||!Object.hasOwn(messages,result.state)
        ||result.downloadAuthorized!==false||result.deliveryConfirmed!==false)fail();
      if(!live())return;
      return show('approval-observed',messages[result.state],{state:result.state,downloadAuthorized:false,deliveryConfirmed:false});
    }catch{
      if(live())return show('unconfirmed','Approval inspection was not confirmed. No automatic retry or download was made.');
    }finally{if(pending===operation)pending=null;}
  }
  return Object.freeze({begin,acknowledge,recover,clear,invalidate(){++epoch;}});
}

// Future inactive page port. Session guards surround SDK construction and reply.
// No callable is constructed at module/controller construction time.
export function createSensitiveApprovalRecoverySdkPort({app,getFunctions,httpsCallable,readActivationMode}){
  if([getFunctions,httpsCallable,readActivationMode].some(fn=>typeof fn!=='function'))fail();
  return async(data,isCurrent)=>{
    const gate=()=>{if(typeof isCurrent!=='function'||isCurrent()!==true||readActivationMode()!=='enabled'
      ||app?.options?.projectId!=='pal-safety-hub-staging'||isCurrent()!==true)fail();};
    gate();const functions=getFunctions(app,'us-central1');gate();
    const callable=httpsCallable(functions,'inspectSensitiveDownloadApprovalV1');gate();
    const response=await callable(data);gate();
    return exact(response,['data']).data;
  };
}
