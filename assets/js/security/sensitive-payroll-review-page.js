// INACTIVE composition for the existing Staging app/Auth instance. No SDK
// import/init, automatic request, storage, export or legacy payroll fallback.
import {createSensitivePayrollReview,createSensitivePayrollReviewSdkPort,createSensitivePayrollReviewDomView} from './sensitive-payroll-review.js';
const unavailable=()=>{throw Error('PAYROLL_REVIEW_UNAVAILABLE');};
export function createSensitivePayrollReviewPage(options){
  const keys=['app','auth','onIdTokenChanged','getFunctions','httpsCallable','readActivationMode','container','document'];
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return unavailable();
  const v=Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(options,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return unavailable();return[key,d.value];}));
  const gate=()=>{if(!v.app||v.app.options?.projectId!=='pal-safety-hub-staging'||v.auth?.app!==v.app||v.readActivationMode()!=='enabled')return unavailable();};
  if(['onIdTokenChanged','getFunctions','httpsCallable','readActivationMode'].some(k=>typeof v[k]!=='function')||!v.container||typeof v.document?.createElement!=='function')return unavailable();
  gate();
  const view=createSensitivePayrollReviewDomView({container:v.container,document:v.document});
  const workspace=createSensitivePayrollReview({auth:v.auth,onIdTokenChanged:v.onIdTokenChanged,view,readPayroll:async(data,current)=>{
    const requestGate=()=>{gate();if(typeof current!=='function'||!current())return unavailable();return 'enabled';};
    requestGate();
    const read=createSensitivePayrollReviewSdkPort({app:v.app,getFunctions:v.getFunctions,httpsCallable:v.httpsCallable,readActivationMode:requestGate});
    const result=await read(data);requestGate();return result;
  },readActivationMode:()=>{gate();return 'enabled';}});
  try{gate();}catch{workspace.close();return unavailable();}
  return workspace; // Explicit select/open only; results never expose private rows.
}
