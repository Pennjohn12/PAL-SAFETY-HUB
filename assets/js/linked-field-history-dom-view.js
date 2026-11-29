// UNWIRED read-only view for the controller's authorized frozen projection.
// No HTML parsing, data fetch, download, storage, role check or page hookup.
const TITLES=Object.freeze({'harness-checklist':'Harness checklist','scissor-lift-inspection':'Scissor lift inspection',
  'scaffold-checklist':'Scaffold checklist','incident-report':'Incident report','decon-setup-checklist':'Decon setup checklist',
  'ppe-inspection-checklist':'PPE inspection checklist','respirator-checklist':'Respirator checklist','demolition-safety-checklist':'Demolition safety checklist'});
const STATES=Object.freeze({draft:'Draft','needs-review':'Needs review',completed:'Completed','completed-with-defects':'Completed with defects'});
const fail=()=>{throw Error('FIELD_HISTORY_DISPLAY_UNAVAILABLE');};
export function createLinkedFieldHistoryDomView(root){
  let document,replace,generation=0;
  try{
    if(!root||root.nodeType!==1||typeof root.replaceChildren!=='function'||!root.ownerDocument||
      typeof root.ownerDocument.createElement!=='function'||typeof root.ownerDocument.createDocumentFragment!=='function')return fail();
    document=root.ownerDocument;replace=root.replaceChildren.bind(root);
  }catch{return fail();}
  const clear=()=>{generation++;try{replace();}catch{return fail();}};
  const text=(tag,value)=>{const node=document.createElement(tag);node.textContent=value;return node;};
  return Object.freeze({clear,render(view){
    const token=++generation; // Own the render before any injected DOM callback.
    try{
      replace();if(token!==generation)return fail();
      if(!view||!Object.isFrozen(view)||!Object.isFrozen(view.documentData)||!Object.isFrozen(view.createdAt)||
        !Object.hasOwn(TITLES,view.formKey)||!Object.hasOwn(STATES,view.status))return fail();
      const fragment=document.createDocumentFragment();
      fragment.append(text('h2',TITLES[view.formKey]),text('p',STATES[view.status]));
      const created=new Date(view.createdAt.seconds*1000).toISOString();
      fragment.append(text('p','Created (UTC): '+created));
      const fields=document.createElement('dl');
      for(const [key,value] of Object.entries(view.documentData)){
        if(typeof value!=='string')return fail();
        fields.append(text('dt',key.replaceAll('_',' ')),text('dd',value));
      }
      fragment.append(fields);
      if(token!==generation)return fail();replace(fragment);if(token!==generation)return fail();
    }catch{
      // A superseded failure must not clear a newer private view.
      if(token===generation){try{clear();}catch{}}return fail();
    }
  }});
}
