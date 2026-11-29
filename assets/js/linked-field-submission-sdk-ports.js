// INACTIVE routing factory using existing app/Functions imports supplied by the
// future reviewed Staging page. No SDK import/init or request at construction.
// Exact two-route allowlist, separate from history. Routing is not authority.
const PROJECT='pal-safety-hub-staging';
const NAMES=Object.freeze(['submitLinkedEmployeeFieldFormV2','reconcileLinkedEmployeeFieldSubmissionV1']);
const fail=()=>{throw Error('FIELD_SUBMISSION_TRANSPORT_UNAVAILABLE');};
function options(value){
  const keys=['app','getFunctions','httpsCallable','readActivationMode'];
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.freeze(Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];})));
}
export function createLinkedFieldSubmissionSdkPorts(value){
  try{
    const v=options(value);
    if(!v.app||typeof v.app!=='object'||[v.getFunctions,v.httpsCallable,v.readActivationMode].some(fn=>typeof fn!=='function'))return fail();
    const ready=()=>{
      // Reading the SDK app options is itself an injected synchronous boundary.
      // Check activation AFTER it, and refuse a project changed by the gate.
      const project=v.app.options?.projectId;
      if(v.readActivationMode()!=='enabled'||project!==PROJECT||v.app.options?.projectId!==project)return fail();
    };
    ready();const functions=v.getFunctions(v.app,'us-central1');ready();
    const result={};
    for(const name of NAMES){
      ready();const call=v.httpsCallable(functions,name);ready();if(typeof call!=='function')return fail();
      result[name]=async request=>{
        try{ready();const response=await call(request);ready();return response;}
        catch{return fail();} // A failed response is NOT proof that submit did not commit. Never retry here.
      };
    }
    return Object.freeze(result);
  }catch{return fail();}
}
