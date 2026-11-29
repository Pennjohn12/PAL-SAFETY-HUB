// INACTIVE text-only projection. Controller supplies frozen data and a live guard.
// Serialize DOM work: reentry replaces the desired job immediately, while the
// outer drain finishes and then installs the newest job. Old throws cannot clear it.
export function createLinkedFieldPendingDomView(root){
  const fail=()=>{throw Error('FIELD_PENDING_DISPLAY_UNAVAILABLE');};
  if(!root||root.nodeType!==1||typeof root.replaceChildren!=='function'||
    typeof root.ownerDocument?.createElement!=='function')fail();
  const doc=root.ownerDocument,replace=root.replaceChildren.bind(root);
  let revision=0,desired=null,draining=false;
  const labels={'needs-verification':'Needs verification',confirmed:'Confirmed submission'};
  function submit(display,guard,onCommit,onFailure){
    if([guard,onCommit,onFailure].some(f=>typeof f!=='function'))fail();
    const before=revision;
    try{if(!guard()||before!==revision)return false;}catch{onFailure();return false;}
    const job={revision:++revision,display,guard,onCommit,onFailure,committed:false};desired=job;
    if(draining)return null;
    draining=true;
    try{
      while(desired){
        const j=desired;desired=null;
        const current=()=>j.revision===revision&&j.guard()&&j.revision===revision;
        try{
          if(!current())continue;
          if(j.display===null){
            replace();
            if(current()){j.onCommit();j.committed=true;}
            continue;
          }
          const d=j.display;
          if(!Object.isFrozen(d)||!Object.isFrozen(d.items)||!Object.isFrozen(d.actions)||
            !Object.hasOwn(labels,d.status)||d.items.length>20)fail();
          const node=doc.createElement('section');
          const add=(tag,value,parent=node)=>{
            if(!current())fail();
            const n=doc.createElement(tag);if(!current())fail();
            n.textContent=value;if(!current())fail();
            parent.append(n);if(!current())fail();return n;
          };
          const button=(label,action)=>{
            const n=add('button',label);n.type='button';n.disabled=d.busy;
            if(!current())fail();
            let used=false;
            n.addEventListener('click',()=>{
              try{
                if(used||d.busy||!current())return;
                used=true;Promise.resolve(action()).catch(()=>{});
              }catch{}
            });
            if(!current())fail();
          };
          add('h2','Saved inspection requests');
          add('p',labels[d.status]);
          add('p','Saved requests may already have been submitted. Verification does not permit resending.');
          button('List saved requests',d.actions.list);
          for(const item of d.items){
            add('p',item.formType);
            add('p','Saved (UTC): '+new Date(item.createdAt.seconds*1000).toISOString());
            button('Open saved request',()=>d.actions.open(item.pendingId));
          }
          if(d.nextAfter!==null)button('More saved requests',d.actions.next);
          if(d.opened)button('Verify opened request',d.actions.confirm);
          button('Reset',d.actions.reset);
          if(!current())continue;
          replace(node);
          // A context change without a nested render must remove this projection.
          if(current()){j.onCommit();j.committed=true;}
          else if(j.revision===revision)replace();
        }catch{
          if(j.revision===revision){
            revision++;
            // A throwing removal cannot guarantee old pixels are gone.
            // Retire controller authority without another implicit retry.
            try{j.onFailure();}catch{}
          }
          // A nested newer job survives the old error and is drained below.
        }
      }
    }finally{draining=false;}
    return job.committed;
  }
  return Object.freeze({
    clear(guard,onCommit,onFailure){return submit(null,guard,onCommit,onFailure);},
    render(display,guard,onCommit,onFailure){return submit(display,guard,onCommit,onFailure);}
  });
}
