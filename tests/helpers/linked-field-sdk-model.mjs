import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
// Shared synthetic SDK-shaped ports; NOT real SDK or network evidence.
export function modelSdk(){
  const counts={store:0,key:0,initialized:0},forbidden=()=>{counts.store++;throw Error('UNEXPECTED_STORE');};
  class Timestamp{}class FieldValue{static serverTimestamp(){return new FieldValue();}}
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  class Param{constructor(name){this.name=name;this.options={};}value(){
    if(this.name==='PAL_ORDINARY_HISTORY_CURSOR_KEY'){counts.key++;throw Error('UNEXPECTED_KEY');}
    return this.name.endsWith('ACTIVATION_MODE')?'disabled':'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';}}
  const db={doc:forbidden,collection:forbidden,collectionGroup:forbidden,runTransaction:forbidden},auth={getUser:forbidden};
  const admin={apps:[],initializeApp(){counts.initialized++;this.apps.push({});},auth:()=>auth,
    firestore:Object.assign(()=>db,{Timestamp,FieldValue}),storage:()=>({})};
  const external={'node:crypto':require('node:crypto'),'firebase-admin':admin,'firebase-admin/firestore':{Timestamp,FieldValue},
    'firebase-admin/auth':{},'firebase-admin/storage':{},'firebase-functions/v2/https':{HttpsError,onCall:(v,fn)=>{
      fn.run=fn;fn.__endpoint={platform:'gcfv2',region:[v.region],timeoutSeconds:v.timeoutSeconds,availableMemoryMb:256,
        minInstances:v.minInstances,maxInstances:v.maxInstances,concurrency:v.concurrency,cpu:v.cpu,serviceAccountEmail:v.serviceAccount,callableTrigger:{}};
      if(v.secrets)fn.__endpoint.secretEnvironmentVariables=v.secrets.map(s=>({key:s.name}));return fn;}},
    'firebase-functions/params':{defineString:name=>new Param(name),defineSecret:name=>new Param(name)}};
  return{external,counts};
}
