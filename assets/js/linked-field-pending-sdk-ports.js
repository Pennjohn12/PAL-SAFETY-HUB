// INACTIVE, separate three-route Staging binding. No SDK import/init, request at
// construction, local private storage, retry or widening of history's routes.
const ROUTES=['prepareLinkedFieldPendingV1','getLinkedFieldPendingV1','listLinkedFieldPendingV1'];
const fail=()=>{throw Error('FIELD_PENDING_TRANSPORT_UNAVAILABLE');};
export function createLinkedFieldPendingSdkPorts(options){
  try{
    const keys=['app','getFunctions','httpsCallable','readActivationMode'];
    if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return fail();
    const v=Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(options,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];}));
    if(!v.app||typeof v.app!=='object'||[v.getFunctions,v.httpsCallable,v.readActivationMode].some(f=>typeof f!=='function'))return fail();
    const ready=()=>{const project=v.app.options?.projectId;if(v.readActivationMode()!=='enabled'||project!=='pal-safety-hub-staging'||v.app.options?.projectId!==project)return fail();};
    ready();const functions=v.getFunctions(v.app,'us-central1');ready();const ports={};
    for(const name of ROUTES){
      ready();const call=v.httpsCallable(functions,name);ready();if(typeof call!=='function')return fail();
      ports[name]=async body=>{try{ready();const reply=await call(body);ready();return reply;}catch{return fail();}};
    }
    return Object.freeze(ports);
  }catch{return fail();}
}
