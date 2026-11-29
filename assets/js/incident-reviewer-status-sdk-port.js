// UNWIRED fixed Staging metadata-only transport. Uses supplied existing SDK
// imports; no initialization, observer, mutation, background call or retry.
const fail=()=>{throw Error('INCIDENT_REVIEWER_STATUS_TRANSPORT_UNAVAILABLE');};
export function createIncidentReviewerStatusSdkPort(options){
  try{
    const keys=['app','getFunctions','httpsCallable','readActivationMode'];
    if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return fail();
    const v=Object.freeze(Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(options,key);
      if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];})));
    if(!v.app||typeof v.app!=='object'||[v.getFunctions,v.httpsCallable,v.readActivationMode].some(fn=>typeof fn!=='function'))return fail();
    const ready=()=>{if(v.readActivationMode()!=='enabled'||v.app.options?.projectId!=='pal-safety-hub-staging')return fail();};
    ready();const functions=v.getFunctions(v.app,'us-central1');ready();
    const call=v.httpsCallable(functions,'getIncidentReviewerAssignmentStatusV1');ready();if(typeof call!=='function')return fail();
    return Object.freeze({getStatus:async request=>{try{ready();const result=await call(request);ready();return result;}catch{return fail();}}});
  }catch{return fail();}
}
