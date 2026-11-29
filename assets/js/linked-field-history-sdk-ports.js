// UNWIRED: use the existing app/getFunctions/httpsCallable imports from the
// reviewed Staging configuration. This module imports/initializes no SDK and
// performs no request at construction. Never bind a Production/unknown app.
// Browser configuration is routing, not authority; server gates still decide.
const PROJECT='pal-safety-hub-staging';
const NAMES=Object.freeze(['listLinkedEmployeeFieldHistoryV1','getLinkedEmployeeFieldRecordV1','changeIncidentReviewerV1']);
const fail=()=>{throw Error('FIELD_HISTORY_SDK_TRANSPORT_UNAVAILABLE');};
function exact(value){
  const keys=['app','getFunctions','httpsCallable','readActivationMode'];
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.freeze(Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];})));
}
export function createLinkedFieldHistorySdkPorts(options){
  try{
    const v=exact(options);
    if(!v.app||typeof v.app!=='object'||[v.getFunctions,v.httpsCallable,v.readActivationMode].some(fn=>typeof fn!=='function'))return fail();
    const ready=()=>{
      if(v.readActivationMode()!=='enabled'||v.app.options?.projectId!==PROJECT)return fail();
    };
    ready();const functions=v.getFunctions(v.app,'us-central1');ready();
    const ports={};
    for(const name of NAMES){
      ready();const call=v.httpsCallable(functions,name);ready();if(typeof call!=='function')return fail();
      ports[name]=async request=>{
        try{ready();const result=await call(request);ready();return result;}
        catch{return fail();} // Invoked mutations may have committed; callers must not retry automatically.
      };
    }
    return Object.freeze(ports);
  }catch{return fail();}
}
