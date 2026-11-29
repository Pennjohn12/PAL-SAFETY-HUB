// SOURCE / INJECTED-FAKE-CLIENT PREPARATION ONLY. Do not install on a native
// client. No SDK imports, client creation, global patches, timers or IO.
// Storage8.4.0 File#createResumableUpload -> Upload.makeRequest ->
// authClient.request is the retained call chain, not simple-upload/File.request_.
// See DOCUMENT_SESSION_SOURCE for Storage pins. Its dependency junctions resolve
// GoogleAuth11.3.0 googleauth.js37643B/441af154f9fbbdfa47429e5fd3ec535b8cfad837976914a660b9913b579a32bd
// and Gaxios7.3.1 gaxios.js22450B/dd3f86c42823271c5424faec676cfd1e29b0bf4d8f56c8dfc002abd6ac7ca89c.
// GoogleAuth gets another client; Gaxios can retry/normalize below this seam.
import {AsyncLocalStorage} from 'node:async_hooks';
import {types, isDeepStrictEqual} from 'node:util';
import {requireDocumentFlowPlan, requireDocumentFlowJourneyPlan, documentFlowGrantPaths, documentFlowHash} from './package6-document-flow-runtime-plan.mjs';
import {createDocumentFlowSessionContract, DOCUMENT_SESSION_SOURCE} from './package6-document-flow-runtime-session-contract.mjs';
const NativePromise=Promise,nativeThen=Promise.prototype.then;
const reserved = new WeakSet();
// Failure survives every observer generation. A successful successor may
// release its lease, but can never erase a predecessor's late failure.
const failedClients = new WeakSet();
const flags = Object.freeze({executionReady: false, nativeQualified: false, ownershipCredit: false, cleanupReady: false});
const missing = Object.freeze(['NATIVE_CLIENT_AND_METHOD_PROVENANCE', 'SHARED_CLIENT_EXCLUSIVITY',
  'NATIVE_RAW_RESPONSE_HEADERS_AND_STATUS', 'TRANSPORT_RETRY_REDIRECT_AUTH_REFRESH',
  'NATIVE_ENDPOINT_AND_BACKEND_ISOLATION', 'REAL_JOURNAL_DURABILITY',
  'PENDING_TRANSPORT_CLOSURE', 'FRESH_METHOD_LOOKUPS_AFTER_RESTORATION_UNCONTAINED']);
const denied = () => Error('P6_DOCUMENT_SESSION_OBSERVER_DENIED');
function object(value) {
  if (!value || !['object', 'function'].includes(typeof value) || types.isProxy(value)) throw denied();
  return value;
}
function own(value, key) {
  object(value); const d = Object.getOwnPropertyDescriptor(value, key);
  if (!d || !Object.hasOwn(d, 'value')) throw denied(); return d.value;
}
function ordinaryPromise(value){
  // Await may assimilate an overridden .then when an own constructor differs.
  // Reject that shape BEFORE reading constructor/then; genuine ordinary
  // Promises settle through the captured intrinsic, never an own .then getter.
  if(!value||types.isProxy(value)||!types.isPromise(value)||Object.getPrototypeOf(value)!==NativePromise.prototype
    ||Object.hasOwn(value,'constructor'))throw denied();
  return value;
}
function exact(value, keys) {
  object(value);
  if (![Object.prototype, null].includes(Object.getPrototypeOf(value)) || Reflect.ownKeys(value).length !== keys.length) throw denied();
  return Object.freeze(Object.fromEntries(keys.map(key => {
    const d = Object.getOwnPropertyDescriptor(value, key);
    if (!d?.enumerable || !Object.hasOwn(d, 'value')) throw denied(); return [key, d.value];
  })));
}
function data(value, depth = 0) {
  if (typeof value === 'string' && value.length <= 8192) return value;
  if (typeof value === 'number' && Number.isSafeInteger(value)) return value;
  if (depth > 4) throw denied(); object(value);
  if (![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw denied();
  const keys = Reflect.ownKeys(value);
  if (keys.length > 8 || keys.some(key => typeof key !== 'string' || ['__proto__', 'constructor', 'prototype'].includes(key))) throw denied();
  return Object.freeze(Object.fromEntries(keys.map(key => [key, data(own(value, key), depth + 1)])));
}
function method(value, name) {
  object(value); const chain = [];
  for (let p = value, n = 0; p !== null && n < 8; n++) {
    object(p); // reject a proxy BEFORE reflection on every traversed prototype
    chain.push(p); const descriptor = Object.getOwnPropertyDescriptor(p, name);
    if (descriptor) {
      if (!Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'function' || types.isProxy(descriptor.value)) throw denied();
      return Object.freeze({chain: Object.freeze(chain), descriptor: Object.freeze({...descriptor}), fn: descriptor.value});
    }
    p = Object.getPrototypeOf(p);
  }
  throw denied();
}
function sameDescriptor(a, b) {
  return !!a && !!b && ['value', 'writable', 'enumerable', 'configurable'].every(key => a[key] === b[key])
    && Object.hasOwn(a, 'value') && Object.hasOwn(b, 'value');
}
function sameMethod(value, key, captured) {
  const current = method(value, key);
  return sameDescriptor(current.descriptor, captured.descriptor) && current.chain.length === captured.chain.length
    && current.chain.every((part, i) => part === captured.chain[i]);
}
function array(value, maximum) {
  object(value); if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype) throw denied();
  const length = own(value, 'length');
  if (!Number.isInteger(length) || length < 1 || length > maximum || Reflect.ownKeys(value).length !== length + 1) throw denied();
  return Array.from({length}, (_, i) => own(value, String(i)));
}
function fakeResponse(raw) {
  // Explicit full SYNTHETIC envelope. Never invoke native status/Headers getters,
  // flatten an unknown header class, or claim this contains native wire headers.
  const row = exact(raw, ['status', 'headers', 'data']); exact(row.data, []);
  const locationHeaders = array(row.headers, 2).map(item => {
    const h = exact(item, ['name', 'value']);
    if (typeof h.name !== 'string' || h.name.toLowerCase() !== 'location' || typeof h.value !== 'string') throw denied();
    return Object.freeze({name: h.name, value: h.value});
  });
  return Object.freeze({status: row.status, locationHeaders: Object.freeze(locationHeaders)});
}

export function createDocumentFlowSessionObserverPreparation(options) {
  return createObserver(options);
}

// Explicit CURRENT journey mode. The supplied binding/ledger diagnostics are
// lifecycle controls, NOT proof of authorization, same-instance provenance or
// native ownership. The actual issuer retains its pre/post-await authority
// checks. The journal privately admits the exact already-planned grant path;
// this controller never repeats seed/grant writes or foundation session rows.
export function createDocumentFlowJourneySessionObserverPreparation(options) {
  const row=exact(options,['plan','journal','binding','ledger','file','storage','authClient','authorizationId']);
  requireDocumentFlowJourneyPlan(row.plan);
  const paths=documentFlowGrantPaths(row.plan,row.authorizationId);
  const captured=Object.freeze([
    [row.binding,'diagnostic'],[row.ledger,'diagnostic'],[row.journal,'diagnostic'],
    [row.journal,'beforeObject'],[row.journal,'afterObject']
  ].map(([receiver,name])=>{
    const fn=own(receiver,name);if(typeof fn!=='function'||types.isProxy(fn))throw denied();
    return Object.freeze({receiver,name,fn});
  }));
  let phase='JOURNEY_READY',unsafe=false,busy=false,token=null,requestDigest=null,uriDigest=null,observed=false;
  function fail(){unsafe=true;throw denied();}
  function check(){
    if(unsafe)return fail();
    for(const p of captured)if(own(p.receiver,p.name)!==p.fn)return fail();
  }
  function port(index,args=[]){
    check();const p=captured[index],result=Reflect.apply(p.fn,p.receiver,args);check();return result;
  }
  function healthy(){
    const b=port(0),l=port(1),j=port(2);
    for(const d of [b,l,j])if(own(d,'unsafe')!==false||own(d,'closed')!==false)return fail();
    if(own(b,'attached')!==true||own(b,'active')!==false||own(b,'preparing')!==false
      ||own(l,'seeded')!==true||own(l,'pending')!==0||own(l,'busy')!==false
      ||own(j,'busy')!==false||own(j,'pending')!==(token&&!observed?1:0))return fail();
  }
  function operation(expected,action){
    if(busy||unsafe||phase!==expected)return fail();busy=true;
    try{healthy();const result=action();healthy();return result;}catch{unsafe=true;throw denied();}finally{busy=false;}
  }
  const control=Object.freeze({
    beginSession(input){return operation('JOURNEY_READY',()=>{
      const {bucket,path,spec}=exact(input,['bucket','path','spec']);
      const s=exact(spec,['metadata','origin','preconditionOpts']),m=exact(s.metadata,['contentType','cacheControl','contentDisposition','metadata']);
      const p=exact(s.preconditionOpts,['ifGenerationMatch']),tags=exact(m.metadata,['palUploadAuthorization','palSecurityStatus']);
      if(bucket!==row.plan.sourceBucket||path!==paths.sourcePath||s.origin!=='*'||p.ifGenerationMatch!==0
        ||m.contentType!==row.plan.file.contentType||m.cacheControl!=='private, no-store, max-age=0'
        ||m.contentDisposition!=='attachment; filename="'+row.plan.file.name+'"'
        ||tags.palUploadAuthorization!==row.authorizationId||tags.palSecurityStatus!=='quarantine')return fail();
      phase='SESSION_PENDING';
    });},
    beforeRequest(digest){return operation('SESSION_PENDING',()=>{
      if(token||requestDigest||typeof digest!=='string'||!/^[a-f0-9]{64}$/.test(digest))return fail();
      requestDigest=digest;
      token=port(3,[{kind:'SESSION_POST',authorizationId:row.authorizationId,requestSha256:digest,sourceGeneration:null,sourceMetageneration:null}]);
      if(!token||types.isProxy(token)||Object.getPrototypeOf(token)!==Object.prototype
        ||Reflect.ownKeys(token).length||!Object.isFrozen(token))return fail();
    });},
    association(checked){return operation('SESSION_PENDING',()=>{
      if(!token||observed||own(checked,'requestSha256')!==requestDigest||own(checked,'modelAssociationMatched')!==true)return fail();
      uriDigest=own(checked,'uriSha256');
      if(port(4,[token,{responseSha256:own(checked,'responseSha256'),generation:null,metageneration:null}])!==undefined)return fail();observed=true;
    });},
    sessionReturned(uri){return operation('SESSION_PENDING',()=>{
      if(!observed||documentFlowHash(uri)!==uriDigest)return fail();phase='SESSION_RETURNED';
    });},
    fail,
    diagnostic(){
      if(busy)return fail();busy=true;
      try{healthy();return Object.freeze({phase,unsafe:false,closed:false,busy:false,...flags});}
      catch{unsafe=true;throw denied();}finally{busy=false;}
    }
  });
  return createObserver({plan:row.plan,journal:row.journal,issuerScope:control,file:row.file,
    storage:row.storage,authClient:row.authClient,authorizationId:row.authorizationId},control);
}

function createObserver(options,journey=null) {
  let plan, issuerScope, journal, file, storage, authClient, authorizationId, paths, contract;
  let originalRequest, originalFile, originalOwn, ports, journalDiagnostic;
  try {
    ({plan, issuerScope, journal, file, storage, authClient, authorizationId} = exact(options,
      ['plan', 'issuerScope', 'journal', 'file', 'storage', 'authClient', 'authorizationId']));
    object(plan); requireDocumentFlowPlan(plan); paths = documentFlowGrantPaths(plan, authorizationId);
    ports = Object.freeze(Object.fromEntries(['beginSession', 'sessionReturned', 'diagnostic', 'fail'].map(name => {
      const fn = own(issuerScope, name); if (typeof fn !== 'function' || types.isProxy(fn)) throw denied(); return [name, fn];
    })));
    journalDiagnostic = own(journal, 'diagnostic'); if (typeof journalDiagnostic !== 'function' || types.isProxy(journalDiagnostic)) throw denied();
    originalRequest = method(authClient, 'request'); originalFile = method(file, 'createResumableUpload');
    originalOwn = Object.getOwnPropertyDescriptor(authClient, 'request');
    if (originalOwn ? !originalOwn.configurable : !Object.isExtensible(authClient)) throw denied();
    contract = createDocumentFlowSessionContract({source: DOCUMENT_SESSION_SOURCE, owner: plan.owner,
      sourceBucket: plan.sourceBucket, authorizationId});
  } catch {throw denied();}
  const context = new AsyncLocalStorage(), invocation = Object.freeze({});
  let stage = 'NEW', attempted = false, installed = false, windowOpen = false, closed = false, unsafe = false, scopeFailed = false, everReserved = false;
  let requestAttempts = 0, pendingRequests = 0, responseCount = 0, restoreAttempts = 0, restored = false, modelCompleted = false, clientReservationRetained = false;
  let primary = null, responseToken = null; const closureFailures = [];
  function note(code) {
    unsafe = true; primary ??= Object.freeze({phase: stage, code});
    if (everReserved) {failedClients.add(authClient); reserved.add(authClient); clientReservationRetained = true;}
    if (!scopeFailed) {scopeFailed = true; try {Reflect.apply(ports.fail, issuerScope, []);} catch { /* fixed primary already retained */ }}
  }
  function fail(code) {note(code); throw denied();}
  function portIdentity() {
    for (const [name, fn] of Object.entries(ports)) if (own(issuerScope, name) !== fn) return fail('ISSUER_PORT_DRIFT');
    if (own(journal, 'diagnostic') !== journalDiagnostic) return fail('JOURNAL_PORT_DRIFT');
  }
  const guardDescriptor = () => ({value: guard, configurable: true, enumerable: false, writable: false});
  function binding() {
    if (own(file, 'storage') !== storage || own(file, 'name') !== paths.sourcePath
      || own(own(file, 'bucket'), 'parent') !== storage || own(own(file, 'bucket'), 'name') !== plan.sourceBucket
      || own(storage, 'authClient') !== authClient || !sameMethod(file, 'createResumableUpload', originalFile)) return fail('BINDING_DRIFT');
    const retry = own(storage, 'retryOptions');
    if (own(retry, 'autoRetry') !== false || own(retry, 'maxRetries') !== 0) return fail('DECLARED_RETRY_CONFIGURATION');
    if (Object.hasOwn(file, 'generation')) return fail('GENERATION_OVERRIDE');
    if (installed) {
      if (!sameDescriptor(Object.getOwnPropertyDescriptor(authClient, 'request'), guardDescriptor())) return fail('GUARD_REPLACED');
      for (let i = 1; i < originalRequest.chain.length; i++) {
        const p = Object.getPrototypeOf(originalRequest.chain[i - 1]); object(p);
        if (p !== originalRequest.chain[i]) return fail('REQUEST_PROTOTYPE_DRIFT');
      }
      if (originalRequest.chain.length > 1 && !sameDescriptor(Object.getOwnPropertyDescriptor(originalRequest.chain.at(-1), 'request'), originalRequest.descriptor)) return fail('REQUEST_PROTOTYPE_DRIFT');
    } else if (!sameMethod(authClient, 'request', originalRequest)) return fail('REQUEST_IDENTITY_DRIFT');
  }
  function health(expectedPhase) {
    if (failedClients.has(authClient)) return fail('CLIENT_FAILURE_LATCH');
    if (closed || unsafe) return fail('CLOSED_OR_UNSAFE');
    portIdentity(); binding();
    const s = Reflect.apply(ports.diagnostic, issuerScope, []);
    if (failedClients.has(authClient)) return fail('CLIENT_FAILURE_LATCH');
    if (closed || unsafe) return fail('CLOSED_OR_UNSAFE');
    const j = Reflect.apply(journalDiagnostic, journal, []);
    if (failedClients.has(authClient)) return fail('CLIENT_FAILURE_LATCH');
    for (const state of [s, j]) if (own(state, 'unsafe') !== false || own(state, 'closed') !== false || own(state, 'busy') !== false) return fail('ISSUER_OR_JOURNAL_UNHEALTHY');
    if (own(s, 'phase') !== expectedPhase || closed || unsafe) return fail('ISSUER_PHASE_OR_REENTRY');
  }
  async function observe(receiver, args) {
    let pending = false;
    try {
      if (!windowOpen || context.getStore() !== invocation || receiver !== authClient) return fail('FOREIGN_OR_CLOSED_INVOCATION');
      if (requestAttempts++ !== 0 || args.length !== 1) return fail('SECOND_REQUEST_OR_ARGUMENTS');
      health('SESSION_PENDING'); stage = 'REQUEST';
      const raw = args[0], row = exact(raw, ['method', 'url', 'params', 'data', 'headers', 'validateStatus']);
      if (typeof row.validateStatus !== 'function' || types.isProxy(row.validateStatus)) return fail('VALIDATE_STATUS_SHAPE');
      // Snapshot all data before use. Never execute the native predicate.
      const snapshot = data({method: row.method, url: row.url, params: row.params, data: row.data, headers: row.headers});
      const token = contract.observeRequest(snapshot);
      health('SESSION_PENDING');
      const fresh = exact(raw, ['method', 'url', 'params', 'data', 'headers', 'validateStatus']);
      if (fresh.validateStatus !== row.validateStatus || !isDeepStrictEqual(snapshot,
        data({method: fresh.method, url: fresh.url, params: fresh.params, data: fresh.data, headers: fresh.headers}))) return fail('REQUEST_CHANGED_BEFORE_FORWARD');
      if(journey){
        journey.beforeRequest(contract.diagnostic().requestSha256);
        health('SESSION_PENDING');
        const admitted=exact(raw,['method','url','params','data','headers','validateStatus']);
        if(admitted.validateStatus!==row.validateStatus||!isDeepStrictEqual(snapshot,
          data({method:admitted.method,url:admitted.url,params:admitted.params,data:admitted.data,headers:admitted.headers})))return fail('REQUEST_CHANGED_DURING_ADMISSION');
      }
      pendingRequests++; pending = true; stage = 'PROVIDER_PENDING';
      let promise;
      try {promise = Reflect.apply(originalRequest.fn, receiver, [raw]);} catch (error) {note('PROVIDER_THROW'); throw error;}
      if (!types.isPromise(promise)) return fail('PROVIDER_NOT_PROMISE');
      try{ordinaryPromise(promise);}catch{return fail('PROVIDER_PROMISE_SHAPE');}
      let response;
      try {response = await Reflect.apply(nativeThen,promise,[value=>value]);} catch (error) {note('PROVIDER_REJECT'); throw error;}
      stage = 'PROVIDER_RESPONSE'; health('SESSION_PENDING');
      responseToken = contract.observeResponse(token, fakeResponse(response)); responseCount++;
      health('SESSION_PENDING'); return response; // same object, no copied provider result
    } catch (error) {note('REQUEST_OBSERVATION'); throw error;}
    finally {if (pending) pendingRequests--;}
  }
  function guard(...args) {
    const result = observe(this, args);
    // A misbehaving fake File may abandon the request promise. Consume its
    // rejection internally as well, without changing the promise it receives.
    Reflect.apply(nativeThen, result, [() => {}, () => {}]); return result;
  }
  function restore() {
    if (!installed || restoreAttempts) return;
    restoreAttempts++;
    try {
      if (!sameDescriptor(Object.getOwnPropertyDescriptor(authClient, 'request'), guardDescriptor())) {
        closureFailures.push('RESTORE_COLLISION'); unsafe = true; return;
      }
      if (originalOwn) Object.defineProperty(authClient, 'request', originalOwn);
      else if (!Reflect.deleteProperty(authClient, 'request')) throw denied();
      installed = false;
      if (!sameMethod(authClient, 'request', originalRequest)) {closureFailures.push('RESTORED_PROTOTYPE_DRIFT'); unsafe = true; return;}
      restored = true;
    } catch {closureFailures.push('RESTORE_FAILED'); unsafe = true;}
  }
  async function run(spec) {
    if (attempted || closed || unsafe) return fail('SECOND_OR_CLOSED_INVOCATION');
    attempted = true; stage = 'ADMISSION';
    let result, completed = false, leased = false;
    try {
      health(journey?'JOURNEY_READY':'GRANT_COMMITTED'); data(spec);
      if (reserved.has(authClient)) return fail('CLIENT_ALREADY_RESERVED'); reserved.add(authClient); leased = true; everReserved = true; clientReservationRetained = true;
      // Foundation scope journals intent here. Journey mode validates only;
      // checked raw-request admission occurs immediately before provider dispatch.
      if (Reflect.apply(ports.beginSession, issuerScope, [{bucket: plan.sourceBucket, path: paths.sourcePath, spec}]) !== undefined) return fail('BEGIN_SESSION_RETURN');
      health('SESSION_PENDING');
      Object.defineProperty(authClient, 'request', guardDescriptor()); installed = true;
      health('SESSION_PENDING'); windowOpen = true; stage = 'FILE_PENDING';
      const promise = context.run(invocation, () => Reflect.apply(originalFile.fn, file, [spec]));
      if (!types.isPromise(promise)) return fail('FILE_NOT_PROMISE');
      try{ordinaryPromise(promise);}catch{return fail('FILE_PROMISE_SHAPE');}
      result = await Reflect.apply(nativeThen,promise,[value=>value]); stage = 'FILE_COMPLETION'; health('SESSION_PENDING');
      if (pendingRequests !== 0 || requestAttempts !== 1 || responseCount !== 1) return fail('MISSING_OR_PENDING_REQUEST_COMPLETION');
      const values = array(result, 1),checked=contract.observeReturnedUri(responseToken, values[0]);
      health('SESSION_PENDING'); stage = 'JOURNAL_COMPLETION';
      if(journey){journey.association(checked);health('SESSION_PENDING');}
      if (Reflect.apply(ports.sessionReturned, issuerScope, [values[0]]) !== undefined) return fail('SESSION_RETURNED_RETURN');
      health('SESSION_RETURNED'); contract.close(); completed = true;
    } catch {note('INVOCATION');}
    finally {
      // Restoration of a method is NOT request settlement or permission to
      // reuse the client. Failed/uncertain clients keep their WeakSet lease.
      windowOpen = false; restore();
      if (closureFailures.length) note('DESCRIPTOR_CLOSURE');
    }
    if (!completed || unsafe || closed) throw denied();
    // A reentrant close/revocation after journal completion must not publish URL.
    stage = 'RETURN';
    try {
      health('SESSION_RETURNED');
      if (failedClients.has(authClient) || pendingRequests !== 0 || !restored || closureFailures.length || !leased) return fail('FINAL_COMPLETION');
    } catch {note('FINAL_HEALTH'); throw denied();}
    // No callback/port invocation after this final check and before publication.
    modelCompleted = true; stage = 'COMPLETE'; reserved.delete(authClient); clientReservationRetained = false;
    return result; // same array; Promise identity is deliberately NOT claimed
  }
  try {binding(); portIdentity();} catch {throw denied();}
  return Object.freeze({run,
    close() {if (closed) return; closed = true; if (!modelCompleted) note('CLOSE_PENDING_OR_INCOMPLETE');},
    diagnostic() {return Object.freeze({stage, closed, unsafe, modelCompleted: modelCompleted && !unsafe && !failedClients.has(authClient), primary,
      requestAttempts, pendingRequests, responseCount, restoreAttempts, restored, guardInstalled: installed, clientReservationRetained,
      clientFailureLatched: failedClients.has(authClient),
      closureFailures: Object.freeze([...closureFailures]), association: contract.diagnostic(), missing, ...flags});}
  });
}
