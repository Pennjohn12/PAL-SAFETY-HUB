// In-memory same-app queue/finalizer composition. No SDK imports, provider
// initialization, files, scanner execution or runtime qualification.
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildUploadReceiptCandidate} from './package6-upload-receipt-candidate.mjs';
import {buildUploadFinalizerRuntimeSource} from './package6-upload-finalizer-runtime-source.mjs';
const ENTRY='functions-public-intake/public-upload-recovery-runtime-candidate.js';
const sha=v=>createHash('sha256').update(v).digest('hex');
const deny=()=>{throw Error('P6_UPLOAD_QUEUE_SOURCE_DRIFT');};
function once(source,before,after){if(source.split(before).length!==2)return deny();return source.replace(before,()=>after);}
export function buildUploadScanQueueSource(){
  const source=buildUploadReceiptCandidate().source,start=source.indexOf('function recordCollection('),end=source.indexOf('function accessState(',start);
  if(start<0||end<=start)return deny();let functions=source.slice(start,end);
  functions=once(functions,"  const source = admin.storage().bucket().file(identity.path, { generation: identity.generation });","  const source = sourceFile(identity.path, { generation: identity.generation });");
  functions=once(functions,"  const destination = admin.storage().bucket(RESCAN_BUCKET.value()).file(metadata.palInitialScanObjectPath);","  const destination = scanFile(metadata.palInitialScanObjectPath);");
  // This composition is the normal intake route, not a replacement of the
  // separately qualified synthetic scanner retry route.
  if(functions.split('  const authorizationRef = db.collection').length!==3)return deny();
  functions=functions.replaceAll('  const authorizationRef = db.collection',"  if (expectedSyntheticTarget !== null) throw Error('P6_UPLOAD_QUEUE_SCOPE_DENIED');\n  const authorizationRef = db.collection");
  const extract=(start,end)=>{const a=source.indexOf(start),b=source.indexOf(end,a+start.length);if(a<0||b<=a||source.indexOf(start,a+start.length)!==-1)return deny();return source.slice(a,b).trim();};
  let audit=extract('async function writeInitialScanAuditOnce(','function sha256StorageFile(');
  audit=once(audit,'const occurredAt = new Date().toISOString();','const occurredAt = new Date(trustedNow()).toISOString();');
  audit=once(audit,'process.env.PAL_TRUSTED_SCANNER_IDENTITY','scannerPrincipal');
  audit=once(audit,'async function writeInitialScanAuditOnce(authorizationRef, evidence)',
    'async function writeInitialScanAuditOnce(authorizationRef, evidence, terminalReplay = false)');
  audit=once(audit,"authorization.state !== 'scan-result-recording'",
    "(!terminalReplay ? authorization.state !== 'scan-result-recording' : authorization.state !== (evidence.result === 'clean' ? 'scan-clean' : 'scan-manual-review'))");
  audit=once(audit,'    if (authorization.scanResultAuditCompleted === true) return false;',
    `    if (terminalReplay && authorization.scanResultAuditCompleted !== true) throw Error('initial-scan-audit-unconfirmed');
    const replayAudit = authorization.scanResultAuditCompleted === true;
    let priorEvent;
    if (replayAudit) {
      if (!head.exists) throw Error('initial-scan-audit-unconfirmed');
      const id = authorization.scanResultAuditEventId;
      if (typeof id !== 'string' || id.length !== 36 || !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(id)) throw Error('initial-scan-audit-unconfirmed');
      const snapshot = await transaction.get(db.collection('sensitiveVaultAuditEvents').doc(id));
      if (!snapshot.exists) throw Error('initial-scan-audit-unconfirmed');
      priorEvent = snapshot.data();
    }`);
  audit=once(audit,"const previousHash = head.exists ? text(head.data()?.eventHash, 64) : '';",
    `const headData = head.exists ? head.data() : null;
    if (head.exists && (!headData || headData.version !== 1 || typeof headData.eventHash !== 'string'
      || headData.eventHash.length !== 64 || !/^[a-f0-9]{64}$/.test(headData.eventHash))) throw Error('initial-scan-audit-head-invalid');
    const previousHash = replayAudit ? priorEvent?.previousHash : (headData?.eventHash || '');`);
  audit=once(audit,'}, previousHash, occurredAt);','}, previousHash, replayAudit ? priorEvent?.occurredAt : occurredAt);');
  audit=once(audit,'    transaction.create(eventRef, { ...event, occurredAtTimestamp: Timestamp.fromDate(new Date(occurredAt)) });',
    `    if (replayAudit) {
      const expectedKeys = [...Object.keys(event), 'occurredAtTimestamp'].sort();
      if (!priorEvent || !auditTimestampMatches(priorEvent.occurredAtTimestamp,event.occurredAt)
        || JSON.stringify(Object.keys(priorEvent).sort()) !== JSON.stringify(expectedKeys)
        || Object.keys(event).some(key => priorEvent[key] !== event[key])) throw Error('initial-scan-audit-unconfirmed');
      return false; // Historical canonical event only, no new audit or release.
    }
    transaction.create(eventRef, { ...event, occurredAtTimestamp: makeAuditTimestamp(occurredAt) });`);
  let processor=extract('async function recordInitialScanResult(body) {','exports.recordInitialScanResultV1 =');
  processor=once(processor,'const completedAt = new Date().toISOString();','const completedAt = new Date(trustedNow()).toISOString();');
  processor=once(processor,'process.env.PAL_TRUSTED_SCANNER_IDENTITY','scannerPrincipal');
  processor=once(processor,'  const currentAuthorization = await authorizationRef.get();','  const currentAuthorization = await authorizationRef.get();\n  scannerGate();');
  processor=once(processor,'    const record = recordCollection(evidence.folder, intakeSnap.data(), vaultSnap.data()).find(item => item?.path === authorization.path);',
    '    scannerGate();\n    const records = recordCollection(evidence.folder, intakeSnap.data(), vaultSnap.data());\n    const record = records.find(item => item?.path === authorization.path);');
  processor=once(processor,'if (!isMatchingTerminalInitialScan({ authorization, record, evidence }))',
    "if (authorization.intakeId !== evidence.intakeId || authorization.folder !== evidence.folder || authorization.path !== evidence.originalIdentity.path\n      || !sameObjectIdentity(authorization.objectIdentity,evidence.originalIdentity) || authorization.scanResultAuditCompleted !== true\n      || typeof authorization.scanResultAuditEventId !== 'string' || !authorization.scanResultAuditEventId\n      || records.filter(item=>item?.path===authorization.path).length !== 1 || record?.retentionState !== undefined\n      || !isMatchingTerminalInitialScan({ authorization, record, evidence }))");
  processor=once(processor,"    return { status: 'duplicate' };",
    "    await writeInitialScanAuditOnce(authorizationRef, evidence, true);\n    scannerGate();\n    return { status: 'duplicate' };");
  if(processor.split('if (!mayApplyInitialScan({ authorization, record, evidence }))').length!==3)return deny();
  processor=processor.replaceAll('if (!mayApplyInitialScan({ authorization, record, evidence }))',
    'if (record.retentionState !== undefined || !sameObjectIdentity(authorization.objectIdentity,evidence.originalIdentity) || !mayApplyInitialScan({ authorization, record, evidence }))');
  const updater=functions.slice(functions.indexOf('async function updateInitialScanRecord('),functions.indexOf('async function queueInitialScan(')).trim();
  if(!updater.startsWith('async function updateInitialScanRecord('))return deny();
  const emitted=`'use strict';
const crypto=require('node:crypto');
const {normalizeObjectIdentity,sameObjectIdentity,chainedAuditEvent,trustedScanner}=require('./sensitive-vault-policy');
const {initialScanMetadata,initialScanEvidence,mayApplyInitialScan,isMatchingTerminalInitialScan}=require('./initial-scan-policy');
const {createUploadFinalizerRuntimeCandidate}=require('./public-upload-finalizer-runtime-candidate');
function createUploadScanQueueCandidate(options){
  const keys=['app','getFirestore','getStorage','HttpsError','FieldValue','readActivationMode','expectedBucket','expectedScanBucket'];
  if(!options||typeof options!=='object'||Array.isArray(options)||Reflect.ownKeys(options).length!==keys.length)throw Error('P6_UPLOAD_QUEUE_PORTS_DENIED');
  const p={};for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error('P6_UPLOAD_QUEUE_PORTS_DENIED');p[key]=d.value;}
  if(['getFirestore','getStorage','HttpsError','readActivationMode'].some(k=>typeof p[k]!=='function')||typeof p.FieldValue?.serverTimestamp!=='function'||typeof p.FieldValue?.delete!=='function')throw Error('P6_UPLOAD_QUEUE_PORTS_DENIED');
  const unavailable=()=>{throw new p.HttpsError('failed-precondition','Protected upload is unavailable.');};
  const identity=()=>{if(p.app?.options?.projectId!=='pal-safety-hub-staging'||p.app.options.storageBucket!==p.expectedBucket||
    [p.expectedBucket,p.expectedScanBucket].some(name=>typeof name!=='string'||/[\\r\\n\\0]/.test(name)||!/^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$/.test(name))||p.expectedBucket===p.expectedScanBucket)return unavailable();};
  const gate=()=>{identity();if(p.readActivationMode()!=='enabled')return unavailable();identity();};identity();
  const nativeRefs=new WeakMap(),nativeFiles=new WeakMap();
  const store=()=>{gate();const value=p.getFirestore(p.app);gate();if(value?.projectId!=='pal-safety-hub-staging'||typeof value.collection!=='function'||typeof value.runTransaction!=='function')return unavailable();gate();return value;};
  const wrapRef=raw=>{const ref={async get(){gate();const result=await raw.get();gate();return result;}};nativeRefs.set(ref,raw);return ref;};
  const unwrap=ref=>{if(!nativeRefs.has(ref))return unavailable();return nativeRefs.get(ref);};
  const db={collection(name){gate();const collection=store().collection(name);gate();return {doc(id){gate();const result=wrapRef(collection.doc(id));gate();return result;}};},
    async runTransaction(callback){gate();const result=await store().runTransaction(async transaction=>{gate();const value=await callback({
      async get(ref){gate();const snap=await transaction.get(unwrap(ref));gate();return snap;},
      create(ref,...args){gate();return transaction.create(unwrap(ref),...args);},
      set(ref,...args){gate();return transaction.set(unwrap(ref),...args);},update(ref,...args){gate();return transaction.update(unwrap(ref),...args);}});gate();return value;});gate();return result;}};
  function file(bucketName,name,options){gate();const storage=p.getStorage(p.app);gate();if(storage?.app!==p.app||typeof storage.bucket!=='function')return unavailable();gate();
    const bucket=storage.bucket(bucketName);gate();if(bucket?.name!==bucketName||typeof bucket.file!=='function')return unavailable();gate();const raw=bucket.file(name,options);gate();
    const result={async getMetadata(){gate();const value=await raw.getMetadata();gate();return value;},async copy(target,options){gate();if(!nativeFiles.has(target))return unavailable();const value=await raw.copy(nativeFiles.get(target),options);gate();return value;}};
    nativeFiles.set(result,raw);return result;}
  const sourceFile=(name,options)=>file(p.expectedBucket,name,options),scanFile=name=>file(p.expectedScanBucket,name);
  const FieldValue=p.FieldValue,text=(value,max=500)=>String(value??'').trim().slice(0,max),vaultRef=id=>db.collection('sensitiveIntakeVaults').doc(id);
  const requireMatchingSyntheticAuthorization=unavailable,requireSyntheticRetryTarget=unavailable;
  ${functions}
  function createScannerProcessor(options){
    const keys=['requireScannerContext','readScannerPrincipal','now','Timestamp'],v={};
    if(!options||typeof options!=='object'||Array.isArray(options)||Reflect.ownKeys(options).length!==keys.length)throw Error('P6_SCAN_PROCESSOR_PORTS_DENIED');
    for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error('P6_SCAN_PROCESSOR_PORTS_DENIED');v[key]=d.value;}
    if(['requireScannerContext','readScannerPrincipal','now'].some(k=>typeof v[k]!=='function')||typeof v.Timestamp!=='function'||!v.Timestamp.prototype||typeof v.Timestamp.fromDate!=='function')throw Error('P6_SCAN_PROCESSOR_PORTS_DENIED');
    const sharedDb=db;
    return Object.freeze({async record(context,body){
      gate();
      const scanUnavailable=()=>{throw new p.HttpsError('permission-denied','Protected scan is unavailable.');};
      let scannerPrincipal;try{scannerPrincipal=v.readScannerPrincipal();}catch{return scanUnavailable();}
      if(typeof scannerPrincipal!=='string'||scannerPrincipal.length>180||!scannerPrincipal||scannerPrincipal.trim()!==scannerPrincipal||/[\\r\\n\\0]/.test(scannerPrincipal))return scanUnavailable();
      function scannerGate(){
        gate();let observed,configured;
        try{observed=v.requireScannerContext(context);configured=v.readScannerPrincipal();}catch{return scanUnavailable();}
        // Mandatory synchronous trusted SERVER envelope, never body/header/email
        // authority or a claim that platform IAM/OIDC has been qualified here.
        if(typeof observed!=='string'||observed.length>180||observed.trim()!==observed||/[\\r\\n\\0]/.test(observed)||configured!==scannerPrincipal||!trustedScanner(observed,scannerPrincipal))return scanUnavailable();gate();
      }
      const trustedNow=()=>{scannerGate();const value=v.now();if(!Number.isSafeInteger(value)||value<0||value>253402300799000)throw Error('P6_SCAN_CLOCK_DENIED');return value;};
      const Timestamp=v.Timestamp;
      function auditTimestampMatches(value,iso){
        const millis=Date.parse(iso);
        if(!Number.isSafeInteger(millis)||new Date(millis).toISOString()!==iso||!value||Object.getPrototypeOf(value)!==Timestamp.prototype)return false;
        const seconds=Math.floor(millis/1000),nanoseconds=(millis-seconds*1000)*1000000;
        return Number.isSafeInteger(value.seconds)&&Number.isInteger(value.nanoseconds)&&value.seconds===seconds&&value.nanoseconds===nanoseconds;
      }
      function makeAuditTimestamp(iso){const value=Timestamp.fromDate(new Date(iso));if(!auditTimestampMatches(value,iso))throw Error('P6_SCAN_AUDIT_TIMESTAMP_DENIED');return value;}
      const db={collection(name){scannerGate();return sharedDb.collection(name);},async runTransaction(callback){
        scannerGate();const result=await sharedDb.runTransaction(async tx=>{scannerGate();const value=await callback({
          async get(ref){scannerGate();const value=await tx.get(ref);scannerGate();return value;},
          create(ref,...args){scannerGate();return tx.create(ref,...args);},set(ref,...args){scannerGate();return tx.set(ref,...args);},
          update(ref,...args){scannerGate();return tx.update(ref,...args);}});scannerGate();return value;});scannerGate();return result;
      }};
      const vaultRef=id=>db.collection('sensitiveIntakeVaults').doc(id);
      ${updater}
      ${audit}
      ${processor}
      scannerGate(); // BEFORE body parsing, provider construction or any read.
      try{const result=await recordInitialScanResult(body);scannerGate();return result;}
      catch(error){if(error instanceof p.HttpsError)throw error;throw new p.HttpsError('unavailable','The protected scan remains unconfirmed.');}
    }});
  }
  return Object.freeze({queueInitialScan,updateInitialScanRecord,createScannerProcessor,createFinalizer(){
    return createUploadFinalizerRuntimeCandidate({app:p.app,getFirestore:p.getFirestore,getStorage:p.getStorage,HttpsError:p.HttpsError,FieldValue:p.FieldValue,
      readActivationMode:p.readActivationMode,expectedBucket:p.expectedBucket,queueInitialScan,updateInitialScanRecord});}});
}
function createUploadRecoveryRuntimeCandidate(options){
  return createUploadScanQueueCandidate(options).createFinalizer();
}
// INACTIVE registration factory only. Public intake/grant authority remains
// inside the actual finalizer; a deployment account is NOT user authority.
function createUploadRecoveryCallableCandidate(options){
  const keys=['runtimeOptions','onCall','serviceAccount'],p={};
  if(!options||typeof options!=='object'||Array.isArray(options)||Reflect.ownKeys(options).length!==keys.length)throw Error('P6_UPLOAD_CALLABLE_PORTS_DENIED');
  for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error('P6_UPLOAD_CALLABLE_PORTS_DENIED');p[key]=d.value;}
  const suffix='@pal-safety-hub-staging.iam.gserviceaccount.com';
  if(typeof p.onCall!=='function'||typeof p.serviceAccount!=='string'||/[\\r\\n\\0]/.test(p.serviceAccount)||!p.serviceAccount.endsWith(suffix)||
    !/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(p.serviceAccount.slice(0,-suffix.length)))throw Error('P6_UPLOAD_CALLABLE_PORTS_DENIED');
  const runtime=createUploadRecoveryRuntimeCandidate(p.runtimeOptions);
  // Preserve the configured finalizer's existing resource policy. Registration
  // is not deployment, a grant, invocation, or native endpoint qualification.
  const route=p.onCall({region:'us-central1',cors:true,timeoutSeconds:120,memory:'512MiB',maxInstances:10,
    serviceAccount:p.serviceAccount},request=>runtime.finalize(request));
  if(typeof route!=='function')throw Error('P6_UPLOAD_CALLABLE_PORTS_DENIED');
  return Object.freeze({finalizePublicIntakeUploadV2:route});
}
module.exports={createUploadScanQueueCandidate,createUploadRecoveryRuntimeCandidate,createUploadRecoveryCallableCandidate};
`;
  new vm.Script(emitted);const base=buildUploadFinalizerRuntimeSource(),files={...base.files,[ENTRY]:emitted,
    'functions-public-intake/initial-scan-policy.js':fs.readFileSync(new URL('../functions-public-intake/initial-scan-policy.js',import.meta.url),'utf8')};
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({entry:ENTRY,factory:'createUploadRecoveryRuntimeCandidate',callableFactory:'createUploadRecoveryCallableCandidate',scannerProcessorMethod:'createScannerProcessor',executionReady:false,
    state:'INACTIVE_SAME_APP_QUEUE_SOURCE_NOT_SDK_STORAGE_SCANNER_OR_HTTP_QUALIFIED',
    files:Object.freeze(Object.entries(files).map(([path,value])=>Object.freeze({path,bytes:Buffer.byteLength(value),sha256:sha(value)})))})});
}
