// UNWIRED text-only assignment metadata and explicit intent controls. No
// content/identity lookup, URL, role authority, request key or background call.
const fail=()=>{throw Error('INCIDENT_REVIEWER_STATUS_DISPLAY_UNAVAILABLE');};
const labels=Object.freeze({absent:'No recorded assignment',active:'Recorded active assignment',revoked:'Recorded revoked assignment'});
export function createIncidentReviewerStatusDomView({root,onAction}={}){
  if(root?.nodeType!==1||typeof root.replaceChildren!=='function'||typeof root.ownerDocument?.createElement!=='function'||
    typeof root.ownerDocument?.createDocumentFragment!=='function'||typeof onAction!=='function')return fail();
  const document=root.ownerDocument,replace=root.replaceChildren.bind(root);let generation=0,consumed=true;
  const clear=()=>{generation++;consumed=true;try{replace();}catch{return fail();}};
  const text=(tag,value)=>{const node=document.createElement(tag);node.textContent=value;return node;};
  return Object.freeze({clear,render(value){
    const token=++generation;consumed=true;
    try{
      replace();if(token!==generation)return fail();
      if(!value||!Object.isFrozen(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==3)return fail();
      for(const key of ['state','version','correlationId']){const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();}
      if(!Object.hasOwn(labels,value.state)||!Number.isSafeInteger(value.version)||value.version<0||
        (value.state==='absent'?value.version!==0:value.version<1)||typeof value.correlationId!=='string'||
        !/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/.test(value.correlationId))return fail();
      const fragment=document.createDocumentFragment();
      fragment.append(text('h2','Incident reviewer assignment'),text('p',labels[value.state]),text('p','Version: '+value.version),
        text('p','This is recorded assignment status, not confirmation of current access. The server checks fresh Admin MFA and incident-specific authorization.'));
      const action=value.state==='active'?'revoke':'grant',button=text('button',action==='grant'?'Grant reviewer access':'Revoke reviewer access');
      button.type='button';button.addEventListener('click',()=>{
        if(token!==generation||consumed)return;consumed=true;button.disabled=true;
        // Consume before the callback: a double click or reentrant handler can
        // produce at most one intent. The coordinator still requires a fresh
        // status snapshot and explicit request identifiers; no automatic retry.
        try{Promise.resolve(onAction(action)).catch(()=>{});}catch{}
      });fragment.append(button);
      if(token!==generation)return fail();replace(fragment);if(token!==generation)return fail();consumed=false;
    }catch{if(token===generation){try{clear();}catch{}}return fail();}
  }});
}
