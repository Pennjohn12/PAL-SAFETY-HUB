import {createLinkedFieldHistoryBrowserComposition} from './linked-field-history-browser-composition.js';
import {createLinkedFieldHistoryCatalogController} from './linked-field-history-catalog-controller.js';

// UNWIRED coordinator over the existing three callable contracts. One view at
// a time; changing operation clears/invalidate BOTH channels before retrieval
// or mutation. No SDK/listener/page hookup, cached authority, optimistic grant,
// background refresh, automatic pagination/retry or legacy store fallback.
// Future authenticated page wiring MUST call reset on signout/account/project
// changes; this module does not independently discover or subscribe to them.
const fail=()=>{throw Error('FIELD_HISTORY_WORKSPACE_UNAVAILABLE');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];}));
}
export function createLinkedFieldHistoryWorkspace(options){
  const v=exact(options,['callables','getContext','catalogView','recordView','readActivationMode']);
  const ports=Object.freeze(exact(v.callables,['listLinkedEmployeeFieldHistoryV1','getLinkedEmployeeFieldRecordV1','changeIncidentReviewerV1']));
  const catalogView=Object.freeze(exact(v.catalogView,['render','clear'])),recordView=Object.freeze(exact(v.recordView,['render','clear']));
  if([...Object.values(ports),...Object.values(catalogView),...Object.values(recordView),v.getContext,v.readActivationMode].some(fn=>typeof fn!=='function'))return fail();
  Object.freeze(v);let generation=0;
  const tryClear=fn=>{try{fn();return true;}catch{return false;}};
  function boundary(){
    const token=++generation;
    const a=tryClear(recordView.clear);if(token!==generation)return {token,status:'ignored'};
    const b=tryClear(catalogView.clear);if(token!==generation)return {token,status:'ignored'};
    return {token,status:a&&b?'ready':'denied'};
  }
  async function invoke(kind,action){
    const start=boundary();if(start.status!=='ready')return Object.freeze({status:start.status});
    try{
      const current=()=>{if(start.token!==generation)return fail();};
      const sync=fn=>(...args)=>{current();const value=fn(...args);current();return value;};
      const remote=fn=>async data=>{current();const result=await fn(data);current();return result;};
      const clear=fn=>()=>{if(start.token!==generation)return;fn();current();};
      const common={getContext:sync(v.getContext),readActivationMode:sync(v.readActivationMode)};
      // Per-operation closures matter: a callback can reset/reenter BEFORE a
      // child allocates its own generation. Shared children plus a final check
      // would permit an obsolete request/render after that reset.
      const controller=kind==='catalog'?createLinkedFieldHistoryCatalogController({...common,
        listPage:remote(ports.listLinkedEmployeeFieldHistoryV1),render:sync(catalogView.render),clear:clear(catalogView.clear)}):
        createLinkedFieldHistoryBrowserComposition({...common,callables:{getLinkedEmployeeFieldRecordV1:remote(ports.getLinkedEmployeeFieldRecordV1),
          changeIncidentReviewerV1:remote(ports.changeIncidentReviewerV1)},render:sync(recordView.render),clear:clear(recordView.clear)});
      const result=await action(controller);if(start.token!==generation)return Object.freeze({status:'ignored'});
      return result;
    }catch{
      if(start.token!==generation)return Object.freeze({status:'ignored'});
      boundary();return Object.freeze({status:'denied'});
    }
  }
  return Object.freeze({reset(){return boundary().status==='ready';},
    list:(scope,after=null)=>invoke('catalog',controller=>controller.load(scope,after)),
    open:submissionId=>invoke('record',controller=>controller.load(submissionId)),
    changeReviewer:request=>invoke('record',controller=>controller.changeReviewer(request))});
}
