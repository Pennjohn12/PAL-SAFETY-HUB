// UNWIRED text-only list for the catalog controller's frozen metadata. Explicit
// clicks only: no automatic retrieval, URLs, payloads, storage or authority.
const TITLES=Object.freeze({'harness-checklist':'Harness checklist','scissor-lift-inspection':'Scissor lift inspection',
  'scaffold-checklist':'Scaffold checklist','incident-report':'Incident report','decon-setup-checklist':'Decon setup checklist',
  'ppe-inspection-checklist':'PPE inspection checklist','respirator-checklist':'Respirator checklist','demolition-safety-checklist':'Demolition safety checklist'});
const STATES=Object.freeze({draft:'Draft','needs-review':'Needs review',completed:'Completed','completed-with-defects':'Completed with defects'});
const fail=()=>{throw Error('FIELD_HISTORY_CATALOG_DISPLAY_UNAVAILABLE');};
export function createLinkedFieldHistoryCatalogDomView({root,onSelect,onNext}={}){
  let document,replace,generation=0;
  try{
    if(!root||root.nodeType!==1||typeof root.replaceChildren!=='function'||typeof root.ownerDocument?.createElement!=='function'||
      typeof root.ownerDocument?.createDocumentFragment!=='function'||typeof onSelect!=='function'||typeof onNext!=='function')return fail();
    document=root.ownerDocument;replace=root.replaceChildren.bind(root);
  }catch{return fail();}
  const clear=()=>{generation++;try{replace();}catch{return fail();}};
  const text=(tag,value)=>{const node=document.createElement(tag);node.textContent=value;return node;};
  function button(label,token,action){
    const node=text('button',label);node.type='button';node.addEventListener('click',()=>{
      if(token!==generation)return;
      try{Promise.resolve(action()).catch(()=>{});}catch{} // No raw provider/DOM error exposure.
    });return node;
  }
  return Object.freeze({clear,render(page){
    // Claim ownership BEFORE any injected DOM call. A synchronous nested
    // render/clear must not lend its generation to this older invocation.
    const token=++generation;
    try{
      replace();if(token!==generation)return fail();
      if(!page||!Object.isFrozen(page)||!Object.isFrozen(page.items)||!Array.isArray(page.items)||page.items.length>20||
        !['mine','project-completed','incident-review'].includes(page.scope))return fail();
      const fragment=document.createDocumentFragment();fragment.append(text('h2','Form history'));
      if(page.items.length===0)fragment.append(text('p','No records in this view.'));
      const list=document.createElement('ul');
      for(const item of page.items){
        if(!item||!Object.isFrozen(item)||!Object.isFrozen(item.createdAt)||!Object.hasOwn(TITLES,item.formKey)||!Object.hasOwn(STATES,item.status)||
          typeof item.id!=='string'||!/^s_[0-9a-f]{64}(?![\s\S])/.test(item.id))return fail();
        const id=item.id,row=document.createElement('li');
        row.append(button(TITLES[item.formKey],token,()=>onSelect(id)),text('p',STATES[item.status]),
          text('p','Created (UTC): '+new Date(item.createdAt.seconds*1000).toISOString()));list.append(row);
      }
      fragment.append(list);
      if(page.nextAfter!==null){
        if(typeof page.nextAfter!=='string'||!(page.scope==='incident-review'?/^[0-9a-f]{64}(?![\s\S])/:/^s_[0-9a-f]{64}(?![\s\S])/).test(page.nextAfter))return fail();
        const request=Object.freeze({scope:page.scope,after:page.nextAfter});
        fragment.append(button('More records',token,()=>onNext(request)));
      }
      if(token!==generation)return fail();replace(fragment);if(token!==generation)return fail();
    }catch{
      // Fail closed for our own view, but do not erase a newer view or revoke
      // its buttons when an older invocation fails after synchronous reentry.
      if(token===generation){try{clear();}catch{}}
      return fail();
    }
  }});
}
