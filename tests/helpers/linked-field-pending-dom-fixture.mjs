// Shared synthetic DOM from the independently supplied UI tests; not a browser evaluator.
import assert from 'node:assert/strict';
export function pendingUiDomFixture(){
  const hooks={};let root;
  const fire=(name,...args)=>{if(hooks[name])hooks[name](...args);};
  function node(tag){
    let value='';
    return {tag,children:[],listeners:{},nodeType:1,
      set textContent(v){fire('text',this);value=v;},get textContent(){return value;},
      set innerHTML(_v){assert.fail('HTML sink');},
      append(...v){fire('append',this);this.children.push(...v);},
      addEventListener(name,fn){fire('listen',this);this.listeners[name]=fn;},
      click(){this.listeners.click?.();},
      replaceChildren(...v){fire('replace',this,v);this.children=v;fire('afterReplace',this,v);}
    };
  }
  const document={createElement(tag){fire('create',tag);return node(tag);}};
  root=node('root');root.ownerDocument=document;
  function all(n=root){return [n,...n.children.flatMap(c=>all(c))];}
  return {root,hooks,all,text:()=>all().map(n=>n.textContent).join('\n'),
    buttons:label=>all().filter(n=>n.tag==='button'&&n.textContent===label)};
}
