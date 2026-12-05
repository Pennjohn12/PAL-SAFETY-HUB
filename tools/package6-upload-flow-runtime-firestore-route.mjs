// Read-only future-host preflight preparation. No SDK import/client/settings
// construction, network or IO-port invocation. An observed tuple is NOT routing
// attestation; native request/stream and independent socket guards remain needed.
// FirestoreType/env must come from the future trusted pinned host, not a request.
// _settingsFrozen is the SDK settings-lock flag, NOT Object.freeze or immutable
// transport state. Later mutation/client-pool endpoints are not attested here.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const SOURCE='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/index.js';
const PIN='eb766fec2be344206944fc5dd5014cceb358dd8d70b395f3fc7ce8c38c2e9096';
const denied=()=>{throw Error('P6_UPLOAD_FIRESTORE_ROUTE_DENIED');};
const own=(value,key)=>{const descriptor=Object.getOwnPropertyDescriptor(value??{},key);if(!descriptor||!Object.hasOwn(descriptor,'value'))return denied();return descriptor.value;};
export function inspectUploadFlowFirestoreRouteSource(read=()=>fs.readFileSync(SOURCE)){
  const bytes=read();if(!Buffer.isBuffer(bytes)||bytes.length!==70308||createHash('sha256').update(bytes).digest('hex')!==PIN)return denied();
  const source=bytes.toString();
  for(const needle of ['if (process.env.FIRESTORE_EMULATOR_HOST)', 'host: process.env.FIRESTORE_EMULATOR_HOST,',
    'settings.servicePath = url.hostname;',"if (url.port !== '' && settings.port === undefined)",
    'delete settings.host;','delete settings.apiEndpoint;','this._settingsFrozen = true;',
    'this._settings = settings;'])if(!source.includes(needle))return denied();
  return Object.freeze({bytes:bytes.length,sha256:PIN,envOverridesHost:true,existingPortCanRemain:true,hostRemovedAfterNormalization:true,
    observationOnly:true,nativeQualified:false,transportVerified:false,executionReady:false});
}
export function observeUploadFlowFirestoreRoute({db,FirestoreType,env}){
  try{
    if(typeof FirestoreType!=='function'||Object.getPrototypeOf(db)!==own(FirestoreType,'prototype'))return denied();
    const settings=own(db,'_settings');
    if(!settings||![Object.prototype,null].includes(Object.getPrototypeOf(settings))||own(db,'_settingsFrozen')!==true
      ||own(db,'_projectId')!=='pal-safety-hub-staging'||own(db,'_databaseId')!=='(default)')return denied();
    for(const [key,expected]of Object.entries({projectId:'pal-safety-hub-staging',databaseId:'(default)',servicePath:'127.0.0.1',port:8095,ssl:false,preferRest:false})){
      if(own(settings,key)!==expected)return denied();
    }
    // Pinned SDK deletes these aliases after applying the emulator setting.
    // A new/reintroduced override must not be mistaken for that applied state.
    if(Object.hasOwn(settings,'host')||Object.hasOwn(settings,'apiEndpoint'))return denied();
    for(const [key,expected]of Object.entries({GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095'})){
      if(own(env,key)!==expected)return denied();
    }
    // Never copy credentials, custom headers, complete settings or raw errors.
    return Object.freeze({projectId:'pal-safety-hub-staging',databaseId:'(default)',servicePath:'127.0.0.1',port:8095,ssl:false,preferRest:false,
      observationOnly:true,nativeQualified:false,transportVerified:false,executionReady:false});
  }catch{return denied();}
}
