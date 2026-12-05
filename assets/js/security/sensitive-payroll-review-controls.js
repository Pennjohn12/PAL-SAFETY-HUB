// INACTIVE controls only. The supplied page owns Auth and all private rendering.
// No SDK, storage, automatic review, token refresh or server-policy substitute.
export function createSensitivePayrollReviewControls({workspace,projectSelect,payrollSelect,purposeInput,reviewButton,statusElement,createCorrelationId}){
  const inputs=[projectSelect,payrollSelect,purposeInput],elements=[...inputs,reviewButton,statusElement];
  if(!workspace||['selectPayroll','open','clearSelection','close'].some(k=>typeof workspace[k]!=='function')
    ||typeof createCorrelationId!=='function'||elements.some(e=>!e)
    ||[...inputs,reviewButton].some(e=>typeof e.addEventListener!=='function'||typeof e.removeEventListener!=='function'))throw Error('PAYROLL_REVIEW_UNAVAILABLE');
  let epoch=0,closed=false,pending=null;
  const listeners=[];
  const connected=()=>elements.every(e=>e.isConnected===true);
  const values=()=>[projectSelect.value,payrollSelect.value,purposeInput.value];
  const same=(a,b)=>a.every((v,i)=>v===b[i]);
  const current=token=>!closed&&token===epoch;
  function status(token,text,disabled){
    if(!current(token))return;
    reviewButton.disabled=disabled;
    if(current(token))statusElement.textContent=text;
  }
  function close(){
    if(closed)return;closed=true;++epoch;pending=null;
    for(const [element,event,handler] of listeners)try{element.removeEventListener(event,handler);}catch{}
    try{workspace.close();}catch{}
    try{reviewButton.disabled=true;statusElement.textContent='Review unavailable.';}catch{}
  }
  function change(){
    if(closed)return;
    try{
      if(!connected()){close();return;}
      const token=++epoch;pending=null;workspace.clearSelection();
      status(token,'Select payroll and enter a purpose, then review.',false);
    }catch{close();}
  }
  function active(token,chosen){
    if(!current(token))return false;
    if(!connected()){close();return false;}
    if(!same(chosen,values())){change();return false;}
    return current(token);
  }
  async function review(event){
    if(closed)return;
    let token,chosen;
    try{
      event.preventDefault();
      if(closed)return;
      if(!connected()){close();return;}
      chosen=values();
      if(pending&&same(pending.values,chosen))return;
      token=++epoch;pending={values:chosen};
      const preserved=workspace.clearSelection();
      if(!active(token,chosen))return;
      const [projectId,payrollId,purpose]=chosen;
      if(!preserved||[projectId,payrollId].some(v=>typeof v!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(v)||/[\r\n]/.test(v))
        ||typeof purpose!=='string'||purpose.trim().length<8||purpose.length>240){
        pending=null;status(token,'Review unavailable. Check selection and purpose.',false);return;
      }
      if(!workspace.selectPayroll({projectId,payrollId})){
        if(active(token,chosen)){pending=null;status(token,'Review unavailable.',false);}return;
      }
      if(!active(token,chosen))return;
      const correlationId=createCorrelationId();
      if(!active(token,chosen))return;
      if(typeof correlationId!=='string'||!/^[A-Za-z0-9_:-]{12,120}$/.test(correlationId)||/[\r\n]/.test(correlationId))throw Error();
      status(token,'Review in progress.',true);
      if(!active(token,chosen))return;
      const result=await workspace.open({purpose,correlationId});
      if(!active(token,chosen))return;
      pending=null;
      // Describes the completed attempt, not a durable Auth/entitlement claim.
      status(token,result?.status==='ready'?'Review request completed.':'Review unavailable.',false);
    }catch{
      if(token===undefined){close();return;}
      if(current(token)){
        try{workspace.clearSelection();if(active(token,chosen)){pending=null;status(token,'Review unavailable.',false);}}catch{close();}
      }
    }
  }
  try{
    for(const element of inputs)for(const event of ['input','change']){
      listeners.push([element,event,change]);element.addEventListener(event,change);
    }
    listeners.push([reviewButton,'click',review]);reviewButton.addEventListener('click',review);
    change();
  }catch{close();throw Error('PAYROLL_REVIEW_UNAVAILABLE');}
  return Object.freeze({close});
}
