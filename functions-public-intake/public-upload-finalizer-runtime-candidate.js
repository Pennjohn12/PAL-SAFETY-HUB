'use strict';
// INACTIVE. The generated handler is supplied only by the reviewed in-memory
// bundle; it is not an active/configured entry or an ambient SDK initialization.
const {createUploadFinalizerCandidate}=require('./public-upload-finalizer-candidate');
function createUploadFinalizerRuntimeCandidate(options){
  const keys=['app','getFirestore','getStorage','HttpsError','FieldValue','readActivationMode','queueInitialScan','updateInitialScanRecord','expectedBucket'];
  if(!options||typeof options!=='object'||Array.isArray(options)||Reflect.ownKeys(options).length!==keys.length)throw Error('P6_UPLOAD_RUNTIME_PORTS_DENIED');
  const p={};for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error('P6_UPLOAD_RUNTIME_PORTS_DENIED');p[key]=d.value;}
  if(['getFirestore','getStorage','HttpsError','readActivationMode','queueInitialScan','updateInitialScanRecord'].some(k=>typeof p[k]!=='function')||typeof p.FieldValue?.serverTimestamp!=='function')throw Error('P6_UPLOAD_RUNTIME_PORTS_DENIED');
  const deny=()=>{throw new p.HttpsError('failed-precondition','Protected upload is unavailable.');};
  const project=()=>{if(p.app?.options?.projectId!=='pal-safety-hub-staging'||typeof p.expectedBucket!=='string'||/[\r\n\0]/.test(p.expectedBucket)||!/^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$/.test(p.expectedBucket)||p.app.options.storageBucket!==p.expectedBucket)return deny();return 'pal-safety-hub-staging';};
  const gate=()=>{project();if(p.readActivationMode()!=='enabled')return deny();project();};
  project(); // identity only, no provider construction or automatic request
  function store(){gate();const db=p.getFirestore(p.app);gate();if(db?.projectId!=='pal-safety-hub-staging'||typeof db.collection!=='function'||typeof db.runTransaction!=='function')return deny();gate();return db;}
  function bucket(){gate();const storage=p.getStorage(p.app);gate();if(storage?.app!==p.app||typeof storage.bucket!=='function')return deny();
    const result=storage.bucket(p.expectedBucket);gate();if(result?.name!==p.expectedBucket||typeof result.file!=='function')return deny();gate();return result;}
  return createUploadFinalizerCandidate({HttpsError:p.HttpsError,FieldValue:p.FieldValue,readActivationMode:p.readActivationMode,readProjectId:project,
    db:{collection(name){const result=store().collection(name);gate();return result;},async runTransaction(callback){gate();const result=await store().runTransaction(callback);gate();return result;}},
    bucket:{file(...args){const result=bucket().file(...args);gate();return result;}},
    async queueInitialScan(...args){gate();const result=await p.queueInitialScan(...args);gate();return result;},
    async updateInitialScanRecord(...args){gate();const result=await p.updateInitialScanRecord(...args);gate();return result;}});
}
module.exports={createUploadFinalizerRuntimeCandidate};
