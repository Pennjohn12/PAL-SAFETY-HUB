// INACTIVE memory-only review workspace. Auth events invalidate every pending
// response, including A to B to A. No storage, export, retry or legacy fallback.
const ID=/^[A-Za-z0-9_-]{1,128}$/;
const unavailable=Object.freeze({status:'unavailable'});
function exact(v,keys){
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)throw Error('PAYROLL_REVIEW_UNAVAILABLE');
  return Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(v,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error('PAYROLL_REVIEW_UNAVAILABLE');return [k,d.value];}));
}
export function createSensitivePayrollReview(options){
  const v=exact(options,['auth','onIdTokenChanged','readPayroll','view','readActivationMode']);
  if(!v.auth||typeof v.onIdTokenChanged!=='function'||typeof v.readPayroll!=='function'||typeof v.readActivationMode!=='function'
    ||['clear','render','setStatus'].some(k=>typeof v.view?.[k]!=='function'))throw Error('PAYROLL_REVIEW_UNAVAILABLE');
  let epoch=0,actor=null,selected=null,closed=false,stop;
  function invalidate(){const token=++epoch;actor=null;selected=null;let cleared=false;try{cleared=v.view.clear()===true;if(token===epoch)v.view.setStatus('unavailable');}catch{cleared=false;}return {token,cleared};}
  function live(token){
    try{const uid=v.auth.currentUser?.uid;
      return !closed&&token===epoch&&actor!==null&&uid===actor&&v.readActivationMode()==='enabled'
        &&v.auth.currentUser?.uid===actor&&token===epoch&&!closed;
    }catch{return false;}
  }
  function clearSelection(){
    if(closed)return {token:epoch,preserved:false};
    const previous=actor,{token,cleared}=invalidate();
    // Only the observer can establish an identity. Ordinary input changes may
    // retain that identity, but never across a failed clear or reentrant epoch.
    try{if(cleared&&previous!==null&&token===epoch&&!closed
      &&v.readActivationMode()==='enabled'&&v.auth.currentUser?.uid===previous
      &&token===epoch&&!closed){actor=previous;return {token,preserved:true};}}catch{}
    return {token,preserved:false};
  }
  function reject(token){
    // Failure permits explicit reselection only under the same post-callback
    // identity/epoch checks as an ordinary clear. Stale failures own no view.
    if(token===epoch)clearSelection();
    return unavailable;
  }
  try{stop=v.onIdTokenChanged(v.auth,user=>{
    if(closed)return;const {token,cleared}=invalidate();
    try{const uid=user?.uid;if(cleared&&typeof uid==='string'&&/^[A-Za-z0-9_:-]{1,128}$/.test(uid)&&v.auth.currentUser?.uid===uid&&token===epoch)actor=uid;}catch{}
  },()=>{if(!closed)invalidate();});if(typeof stop!=='function')throw Error();}
  catch{closed=true;invalidate();throw Error('PAYROLL_REVIEW_UNAVAILABLE');}
  return Object.freeze({
    selectPayroll(input){
      if(closed)return false;const {token,preserved}=clearSelection();
      try{const s=exact(input,['payrollId','projectId']);
        if(typeof s.payrollId!=='string'||!ID.test(s.payrollId)||/[\r\n]/.test(s.payrollId)||typeof s.projectId!=='string'||!ID.test(s.projectId)||/[\r\n]/.test(s.projectId))return false;
        if(!preserved)return false;
        if(!live(token)||token!==epoch||closed){if(token===epoch&&!closed)invalidate();return false;}
        selected=Object.freeze(s);return true;
      }catch{return false;}
    },
    async open(input){
      const token=++epoch;try{
        if(!selected||!live(token))return reject(token);const selection=selected;
        const d=exact(input,['purpose','correlationId']);
        if(typeof d.purpose!=='string'||d.purpose.trim().length<8||d.purpose.length>240||typeof d.correlationId!=='string'||!/^[A-Za-z0-9_:-]{12,120}$/.test(d.correlationId))return reject(token);
        if(v.view.clear()!==true)return reject(token);if(!live(token)||selected!==selection)return reject(token);
        v.view.setStatus('loading');if(!live(token)||selected!==selection)return reject(token);
        // Injected provider construction may synchronously reenter Auth/selection.
        // The page must check this same request epoch at each SDK boundary.
        const response=await v.readPayroll({payrollId:selection.payrollId,purpose:d.purpose,correlationId:d.correlationId},()=>live(token)&&selected===selection);
        if(!live(token)||selected!==selection)return reject(token);
        const result=exact(response,['status','record']);
        if(result.status!=='payroll-review-ready'||result.record?.id!==selection.payrollId||result.record?.projectId!==selection.projectId)return reject(token);
        if(v.view.render(result.record)!==true)return reject(token);
        if(!live(token)||selected!==selection)return reject(token);
        v.view.setStatus('ready');if(!live(token)||selected!==selection)return reject(token);
        return Object.freeze({status:'ready'}); // Never return private contents to a generic page/cache.
      }catch{return reject(token);}
    },
    clearSelection(){return clearSelection().preserved;},
    invalidate(){if(!closed)invalidate();},
    close(){if(closed)return;closed=true;invalidate();try{stop();}catch{}}
  });
}

export function createSensitivePayrollReviewSdkPort(options){
  const v=exact(options,['app','getFunctions','httpsCallable','readActivationMode']);
  const gate=()=>{if(v.readActivationMode()!=='enabled'||v.app?.options?.projectId!=='pal-safety-hub-staging')throw Error('PAYROLL_REVIEW_UNAVAILABLE');};
  if(typeof v.getFunctions!=='function'||typeof v.httpsCallable!=='function'||typeof v.readActivationMode!=='function')throw Error('PAYROLL_REVIEW_UNAVAILABLE');
  return async data=>{
    gate();const functions=v.getFunctions(v.app,'us-central1');gate();
    const fn=v.httpsCallable(functions,'getSensitivePayrollReviewV1');gate();
    const result=await fn(data);gate();return result.data;
  };
}

export function createSensitivePayrollReviewDomView({container,document}){
  let generation=0;
  function clear(){++generation;container.hidden=true;container.replaceChildren();return true;}
  return Object.freeze({clear,setStatus(status){
    if(!['unavailable','loading','ready'].includes(status))throw Error('PAYROLL_REVIEW_UNAVAILABLE');
    // Status is fixed text only. Private rows are never serialized to attributes.
    container.setAttribute('aria-busy',status==='loading'?'true':'false');
  },render(record){
    const token=++generation;try{
      container.hidden=true;container.replaceChildren();if(token!==generation)return false;
      if(!record||typeof record.workDate!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(record.workDate)||!Array.isArray(record.documentData?.rows)||record.documentData.rows.length>150)throw Error();
      const root=document.createElement('section');if(token!==generation)return false;
      const put=text=>{if(token!==generation)throw Error();const p=document.createElement('p');if(token!==generation)throw Error();p.textContent=text;if(token!==generation)throw Error();root.appendChild(p);if(token!==generation)throw Error();};
      put('Protected payroll review '+record.workDate);
      for(const row of record.documentData.rows){
        if(typeof row.workerName!=='string'||row.workerName.length>160||typeof row.ssnLast4!=='string'||!/^\d{4}$/.test(row.ssnLast4)||typeof row.totalHours!=='string'||row.totalHours.length>160)throw Error();
        put(row.workerName+' | SSN last four '+row.ssnLast4+' | Hours '+row.totalHours);
      }
      if(token!==generation)return false;container.replaceChildren(root);if(token!==generation)return false;container.hidden=false;return token===generation;
    }catch{if(token===generation)try{clear();}catch{}return false;}
  }});
}
