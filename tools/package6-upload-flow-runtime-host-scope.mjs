// INACTIVE source preparation, no SDK import/client construction/settings call
// on import. Future invocation requires a separately approved guarded host.
// Supplied env/type are trusted host inputs, NOT independent routing evidence.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {observeUploadFlowFirestoreRoute} from './package6-upload-flow-runtime-firestore-route.mjs';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/';
const sources=Object.freeze([
  Object.freeze({path:root+'firebase-admin@14.5.0/node_modules/firebase-admin/lib/storage/storage.js',bytes:5141,
    sha256:'c19df615b10afffa9244fd83e91dda5c7ea32b86e3943563efc91a326330b35c',
    needles:Object.freeze(['if (!process.env.STORAGE_EMULATOR_HOST && process.env.FIREBASE_STORAGE_EMULATOR_HOST)',
      'process.env.STORAGE_EMULATOR_HOST = `http://${process.env.FIREBASE_STORAGE_EMULATOR_HOST}`;'])}),
  Object.freeze({path:root+'@google-cloud+storage@8.4.0/node_modules/@google-cloud/storage/build/cjs/src/storage.js',bytes:47308,
    sha256:'d6f84f6f3ee2fd451faa07f4df297c54e1603c89c85440aac240b870de726e45',
    needles:Object.freeze(['const EMULATOR_HOST = process.env.STORAGE_EMULATOR_HOST;',"if (typeof EMULATOR_HOST === 'string')",
      'apiEndpoint = Storage.sanitizeEndpoint(EMULATOR_HOST);'])}),
  Object.freeze({path:root+'@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/index.js',bytes:70308,
    sha256:'eb766fec2be344206944fc5dd5014cceb358dd8d70b395f3fc7ce8c38c2e9096',
    needles:Object.freeze(['const mergedSettings = { ...this._settings, ...settings };',
      'this.validateAndApplySettings(mergedSettings);','this._settingsFrozen = true;',
      "if (url.port !== '' && settings.port === undefined)",'delete settings.host;','delete settings.apiEndpoint;'])})
]);
const denied=()=>{throw Error('P6_UPLOAD_HOST_SCOPE_DENIED');};
const attempts=new WeakMap();
const own=(value,key)=>{const d=Object.getOwnPropertyDescriptor(value??{},key);if(!d||!Object.hasOwn(d,'value'))return denied();return d.value;};
const required=Object.freeze({GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',
  FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'});
// Includes Admin's SECOND Storage override, which can create STORAGE_EMULATOR_HOST
// at provider construction. No env value is copied to a report or exception.
const absent=Object.freeze(['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN',
  'FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST','FIREBASE_STORAGE_EMULATOR_HOST','NODE_OPTIONS','NODE_PATH',
  'NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','NODE_USE_ENV_PROXY','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY',
  'http_proxy','https_proxy','all_proxy']);
export function inspectUploadFlowHostSettingsSource(read=path=>fs.readFileSync(path)){
  try{
    for(const row of sources){const bytes=read(row.path);
      if(!Buffer.isBuffer(bytes)||bytes.length!==row.bytes||createHash('sha256').update(bytes).digest('hex')!==row.sha256
        ||row.needles.some(needle=>!bytes.toString('utf8').includes(needle)))return denied();}
    return Object.freeze({sources:Object.freeze(sources.map(({path,bytes,sha256})=>Object.freeze({path,bytes,sha256}))),
      adminStorageAliasCanMutateEnvironment:true,explicitFirestorePortRequired:true,
      nativeQualified:false,transportVerified:false,executionReady:false});
  }catch{return denied();}
}
export function requireUploadFlowHostScope(env){
  try{
    for(const [key,value]of Object.entries(required))if(own(env,key)!==value)return denied();
    // Presence, not truthiness: Storage accepts even an EMPTY string override.
    for(const key of absent)if(Object.hasOwn(env,key))return denied();
    return Object.freeze({declaredProject:'pal-safety-hub-staging',declaredFirestoreHost:'127.0.0.1:8095',
      observationOnly:true,nativeQualified:false,transportVerified:false,executionReady:false});
  }catch{return denied();}
}
export function applyUploadFlowHostFirestoreSettings(options){
  try{
    if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==3)return denied();
    const {db,FirestoreType,env}=Object.fromEntries(['db','FirestoreType','env'].map(key=>{
      const d=Object.getOwnPropertyDescriptor(options,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return denied();return [key,d.value];
    }));
    requireUploadFlowHostScope(env); // MUST precede the settings port, not follow it.
    if(attempts.has(db)){attempts.get(db).unsafe=true;return denied();}
    if(typeof FirestoreType!=='function'||Object.getPrototypeOf(db)!==own(FirestoreType,'prototype')
      ||own(db,'_settingsFrozen')!==false||own(db,'_projectId')!=='pal-safety-hub-staging'
      ||own(db,'_databaseId')!=='(default)'||Object.hasOwn(db,'settings'))return denied();
    // Originality of the supplied type/prototype remains the future pinned
    // host's responsibility; a current method lookup cannot prove source origin.
    const descriptor=Object.getOwnPropertyDescriptor(FirestoreType.prototype,'settings');
    if(!descriptor||!Object.hasOwn(descriptor,'value')||typeof descriptor.value!=='function')return denied();
    // Retained SDK merges settings and may retain an existing port. Supply ALL
    // intended tuple values, then observe normalized SAME-client settings.
    const attempt={unsafe:false};attempts.set(db,attempt); // Never retry/reenter an uncertain invocation.
    const result=descriptor.value.call(db,{projectId:'pal-safety-hub-staging',databaseId:'(default)',
      host:'127.0.0.1:8095',port:8095,ssl:false,preferRest:false});
    if(result!==undefined){try{Promise.prototype.then.call(result,()=>{},()=>{});}catch{}return denied();}
    if(attempt.unsafe)return denied();
    requireUploadFlowHostScope(env);
    return observeUploadFlowFirestoreRoute({db,FirestoreType,env});
  }catch{return denied();}
}
