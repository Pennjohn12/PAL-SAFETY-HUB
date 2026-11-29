// Inactive transport connection. Use the page's EXISTING reviewed Staging SDK;
// no SDK import/init, sign-in, request at construction, activation or fallback.
const PROJECT='pal-safety-hub-staging';
export const DAILY_COMPLETION_CALLABLE_NAMES=Object.freeze([
  'getDailySafetyRevisionBaseV1','createDailySafetyRevisionV1','reconcileDailySafetyRevisionV1',
  'assignDailySafetyRevisionAttendeeV1','reconcileDailySafetyRevisionAttendeeAssignmentV1',
  'signDailySafetyRevisionV2','reconcileDailySafetyRevisionSignatureV2',
  'finalizeDailySafetyRevisionV1','reconcileDailySafetyRevisionCompletionV1','getMyDailySafetySignoffV1'
]);
const fail=()=>{throw Error('DAILY_COMPLETION_TRANSPORT_UNAVAILABLE');};
export function createDailySafetyCompletionSdkPorts(options){try{
  const keys=['app','getFunctions','httpsCallable','readActivationMode'];
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return fail();
  const v=Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(options,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];}));
  if([v.getFunctions,v.httpsCallable,v.readActivationMode].some(f=>typeof f!=='function'))return fail();
  const ready=()=>{if(v.readActivationMode()!=='enabled'||v.app?.options?.projectId!==PROJECT)return fail();};
  ready();const functions=v.getFunctions(v.app,'us-central1');ready();const result={};
  for(const name of DAILY_COMPLETION_CALLABLE_NAMES){
    ready();const call=v.httpsCallable(functions,name);ready();if(typeof call!=='function')return fail();
    result[name]=async data=>{try{ready();const answer=await call(data);ready();return answer;}catch{return fail();}};
  }
  return Object.freeze(result);
}catch{return fail();}}
