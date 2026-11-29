import {createIncidentReviewerStatusController} from './incident-reviewer-status-controller.js';
import {createLinkedFieldHistoryBrowserComposition} from './linked-field-history-browser-composition.js';

// UNWIRED coordinator, not an Admin authority decision. Future Auth/project
// wiring MUST reset on changes. No SDK, observer, page hookup, content read,
// optimistic grant, background refresh, generated retry key or legacy fallback.
// A recorded assignment is not proof the target can currently read an incident.
const fail=()=>{throw Error('INCIDENT_REVIEWER_WORKSPACE_UNAVAILABLE');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.freeze(Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];})));
}
const outcome=status=>Object.freeze({status});
export function createIncidentReviewerWorkspace(options){
  const v=exact(options,['callables','getContext','readActivationMode','statusView']);
  const ports=exact(v.callables,['getIncidentReviewerAssignmentStatusV1','changeIncidentReviewerV1']);
  const view=exact(v.statusView,['render','clear']);
  if([...Object.values(ports),...Object.values(view),v.getContext,v.readActivationMode].some(fn=>typeof fn!=='function'))return fail();
  let generation=0,selection=null,closed=false;
  function clear(){try{view.clear();return true;}catch{return false;}}
  function boundary(){const token=++generation;selection=null;const cleared=clear();return {token,cleared};}
  function context(){const c=exact(v.getContext(),['actorUid','projectId']);
    if(typeof c.actorUid!=='string'||!/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/.test(c.actorUid)||
      typeof c.projectId!=='string'||!/^[A-Za-z0-9_-]{1,128}(?![\s\S])/.test(c.projectId))return fail();return c;}
  function operation(token,start){
    const current=()=>{if(closed||token!==generation)return fail();};
    const sync=fn=>(...args)=>{current();const result=fn(...args);current();return result;};
    const fresh=()=>{current();const value=context();current();
      if(value.actorUid!==start.actorUid||value.projectId!==start.projectId)return fail();return value;};
    const enabled=()=>{current();const value=v.readActivationMode();current();if(value!=='enabled')return fail();return value;};
    const ownedClear=()=>{if(!closed&&token===generation){view.clear();current();}};
    return {current,sync,fresh,enabled,ownedClear};
  }
  return Object.freeze({
    reset(){if(closed)return false;const b=boundary();return b.cleared&&b.token===generation;},
    close(){if(closed)return true;closed=true;return boundary().cleared;},
    async inspect(value){
      if(closed)return outcome('denied');const b=boundary();
      if(b.token!==generation)return outcome('ignored');if(!b.cleared)return outcome('denied');
      try{
        const start=context(),o=operation(b.token,start);o.current();o.enabled();
        const request=exact(value,['projectId','submissionId','reviewerUid','correlationId']);
        const controller=createIncidentReviewerStatusController({getContext:o.fresh,readActivationMode:o.enabled,
          lookupStatus:async body=>{o.current();const result=await ports.getIncidentReviewerAssignmentStatusV1(body);o.current();return result;},
          render:o.sync(view.render),clear:o.ownedClear});
        const result=await controller.load(request);o.current();o.fresh();o.enabled();
        if(result.status==='loaded')selection=Object.freeze({start,request,assignment:result.assignment});
        return result;
      }catch{if(b.token!==generation||closed)return outcome('ignored');boundary();return outcome('denied');}
    },
    async change(value){
      if(closed)return outcome('denied');const saved=selection,b=boundary();let invoked=false;
      if(b.token!==generation)return outcome('ignored');if(!b.cleared||!saved)return outcome('denied');
      try{
        const o=operation(b.token,saved.start);o.fresh();o.enabled();
        const intent=exact(value,['action','correlationId','idempotencyKey']);
        if(!['grant','revoke'].includes(intent.action)||intent.action==='grant'&&saved.request.reviewerUid===saved.start.actorUid||
          intent.action==='grant'&&saved.assignment.state==='active'||intent.action==='revoke'&&saved.assignment.state!=='active')return fail();
        const controller=createLinkedFieldHistoryBrowserComposition({getContext:o.fresh,readActivationMode:o.enabled,
          render:()=>fail(),clear:o.ownedClear,callables:{getLinkedEmployeeFieldRecordV1:()=>fail(),
            changeIncidentReviewerV1:async body=>{o.fresh();o.enabled();invoked=true;
              const result=await ports.changeIncidentReviewerV1(body);o.current();return result;}}});
        const result=await controller.changeReviewer({action:intent.action,projectId:saved.request.projectId,
          submissionId:saved.request.submissionId,reviewerUid:saved.request.reviewerUid,expectedVersion:saved.assignment.version,
          correlationId:intent.correlationId,idempotencyKey:intent.idempotencyKey});
        o.current();o.fresh();o.enabled();
        // Never synthesize another assignment or replay/retry on uncertainty.
        // Even success consumes the local snapshot; a NEW explicit lookup is
        // needed before another action. Existing server CAS remains authority.
        return result;
      }catch{if(b.token!==generation||closed)return outcome('ignored');boundary();return outcome(invoked?'unconfirmed':'denied');}
    }
  });
}
