'use strict';

// Inactive composition. Providers are injected only; this module registers no
// routes or SDKs and deliberately knows no production bucket or signing method.
const { createHash } = require('node:crypto');
const { createEmployeeCertificationUploadCandidate } = require('./employee-certification-upload-candidate');
const { createEmployeeCertificationRepository } = require('./employee-certification-repository');
const { createEmployeeCertificationProjection } = require('./employee-certification-projection');

const KEY = /^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const GENERATION = /^[1-9][0-9]{0,39}(?![\s\S])/;
const TYPES = new Map([['pdf','application/pdf'],['jpg','image/jpeg'],['jpeg','image/jpeg'],['png','image/png']]);
const denied = () => { throw Object.assign(new Error('Employee certification operation unavailable.'), {code:'permission-denied'}); };
const iso = x => typeof x === 'string' && x.length === 24 && Number.isFinite(Date.parse(x)) && new Date(x).toISOString() === x;
const match = (a,b,keys) => Boolean(a && b && keys.every(key => a[key] === b[key]));
const binding = ['authorizationId','submissionId','ownerUid','employeeId','linkVersion','lockVersion'];
const identity = ['path','generation','sha256','size','contentType'];
function grantMetadata(value) {
  return Object.freeze(Object.fromEntries(binding.map(key => [key,String(value[key])])));
}
function descriptor(value) {
  if (!value || typeof value.authorizationId !== 'string' || !KEY.test(value.authorizationId)
      || typeof value.submissionId !== 'string' || !KEY.test(value.submissionId)
      || typeof value.employeeId !== 'string' || !KEY.test(value.employeeId)
      || typeof value.ownerUid !== 'string' || !/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/.test(value.ownerUid)
      || !Number.isSafeInteger(value.linkVersion) || value.linkVersion < 1
      || !Number.isSafeInteger(value.lockVersion) || value.lockVersion < 1
      || typeof value.path !== 'string' || !Number.isSafeInteger(value.size)
      || value.size <= 0 || value.size >= 25 * 1024 * 1024) denied();
  const suffix = value.path.split('.').pop();
  if (value.path !== 'quarantine/employeeCertifications/' + value.employeeId + '/' + value.submissionId + '.' + suffix
      || !TYPES.has(suffix) || TYPES.get(suffix) !== value.contentType) denied();
}
function signatureMatches(prefix, type) {
  // Same recognized prefixes as the existing Package 6 PDF/JPEG/PNG intake
  // policy subset. This is sniffing, not malware scanning or file sanitization.
  if (type === 'application/pdf') return prefix.subarray(0,5).equals(Buffer.from('%PDF-'));
  if (type === 'image/jpeg') return prefix.subarray(0,3).equals(Buffer.from([0xff,0xd8,0xff]));
  return type === 'image/png' && prefix.equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]));
}
function createPrivateCertificationStorage({ bucket, uploadOrigin, now, signCreateOnly, readGenerationMetadata, streamGeneration }) {
  if (typeof bucket !== 'string' || !/^[a-z0-9][a-z0-9._-]{1,221}[a-z0-9]$/.test(bucket)
      || [now,signCreateOnly,readGenerationMetadata,streamGeneration].some(fn=>typeof fn !== 'function')) denied();
  const allowedURL = new URL(uploadOrigin);
  if (allowedURL.protocol !== 'https:' || allowedURL.origin !== uploadOrigin) denied();
  return Object.freeze({
    async prepareUpload(value) {
      descriptor(value);
      const before = now();
      if (!iso(before) || !iso(value.expiresAt) || value.expiresAt <= before
          || Date.parse(value.expiresAt)-Date.parse(before)>900000) denied();
      const constraints = Object.freeze({ bucket, path:value.path, method:'PUT', ifGenerationMatch:'0',
        contentType:value.contentType, contentLength:value.size, expiresAt:value.expiresAt,
        cacheControl:'private, no-store, max-age=0', metadata:grantMetadata(value) });
      // Signer must actually enforce these bindings; an offline receipt is not
      // proof of provider behavior or browser support for signed headers.
      const receipt = await signCreateOnly(constraints);
      const checked = now();
      if (!iso(checked) || checked < before || checked >= value.expiresAt
          || !match(receipt,constraints,['bucket','path','method','ifGenerationMatch','contentType','contentLength','expiresAt','cacheControl'])
          || !match(receipt.metadata,constraints.metadata,binding)
          || typeof receipt.url !== 'string' || receipt.url.length>4096) denied();
      const url = new URL(receipt.url);
      if (url.origin !== allowedURL.origin || url.username || url.password || url.hash || !url.search) denied();
      // Only host-selected fixed headers accompany the URL. Do not forward
      // arbitrary provider response keys or expose signer metadata via logs.
      const headers = {'Content-Type':constraints.contentType, 'Cache-Control':constraints.cacheControl,
        'x-goog-if-generation-match':'0'};
      for (const [key,val] of Object.entries(constraints.metadata)) headers['x-goog-meta-'+key.toLowerCase()] = val;
      return { url:url.href, method:'PUT', expiresAt:value.expiresAt, headers:Object.freeze(headers) };
    },
    async inspectExactObject(value) {
      descriptor(value);
      if (typeof value.generation !== 'string' || !GENERATION.test(value.generation)) denied();
      const locator = Object.freeze({bucket,path:value.path,generation:value.generation});
      const metadata = await readGenerationMetadata(locator);
      if (!match(metadata,locator,['bucket','path','generation']) || metadata.size !== value.size
          || metadata.contentType !== value.contentType || !iso(metadata.createdAt)
          || !match(metadata.custom,grantMetadata(value),binding)) denied();
      const createdAt = metadata.createdAt;
      const opened = await streamGeneration(locator);
      if (!match(opened,locator,['bucket','path','generation'])
          || typeof opened.chunks?.[Symbol.asyncIterator] !== 'function') denied();
      const hash = createHash('sha256');
      let size=0, prefix=Buffer.alloc(0);
      for await (const bytes of opened.chunks) {
        if (!(bytes instanceof Uint8Array) || bytes.byteLength < 1 || bytes.byteLength > value.size-size) denied();
        size += bytes.byteLength;
        if (prefix.length<8) prefix=Buffer.concat([prefix,Buffer.from(bytes.subarray(0,8-prefix.length))]);
        hash.update(bytes);
      }
      if (size !== value.size || !signatureMatches(prefix,value.contentType)) denied();
      return {path:value.path,generation:value.generation,size,contentType:value.contentType,
        createdAt,authorizationId:value.authorizationId,sha256:hash.digest('hex'),signatureVerified:true};
    }
  });
}

function createEmployeeScannerAdmission({ verifyRequest, scannerPrincipal, now, allowReport = () => true }) {
  if (typeof verifyRequest !== 'function' || typeof now !== 'function' || typeof allowReport !== 'function' || typeof scannerPrincipal !== 'string'
      || !scannerPrincipal || scannerPrincipal.trim() !== scannerPrincipal) denied();
  // verifyRequest uses the reviewed scanner OIDC verifier port signature
  // (rawHeaders -> principal, expiresAtMillis), not a body-supplied identity.
  return async function verifyScannerReport(request) {
    if (request?.method !== 'POST' || !Buffer.isBuffer(request.rawBody) || !request.rawBody.length
        || request.rawBody.length>8192 || !Array.isArray(request.rawHeaders)
        || request.rawHeaders.length>256 || !request.rawHeaders.every(x => typeof x==='string')) denied();
    const body=Buffer.from(request.rawBody);
    const auth=await verifyRequest({rawHeaders:[...request.rawHeaders]});
    const checked=now();
    if (!iso(checked) || auth?.principal !== scannerPrincipal || !Number.isSafeInteger(auth.expiresAtMillis)
        || auth.expiresAtMillis<=Date.parse(checked) || auth.expiresAtMillis>253402300799999) denied();
    const data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(body));
    const keys=['kind','result','objectIdentity',...binding];
    if (!data || Object.keys(data).length !== keys.length || !keys.every(key=>Object.hasOwn(data,key))
        || data.kind!=='employee-certification-source-scan-v1' || !['clean','infected','error'].includes(data.result)
        || !data.objectIdentity || Object.keys(data.objectIdentity).length!==identity.length
        || !identity.every(key=>Object.hasOwn(data.objectIdentity,key))) denied();
    const objectIdentity=Object.freeze(Object.fromEntries(identity.map(key=>[key,data.objectIdentity[key]])));
    descriptor({...data,...objectIdentity});
    if (typeof objectIdentity.generation !== 'string' || !GENERATION.test(objectIdentity.generation)
        || typeof objectIdentity.sha256 !== 'string' || !/^[a-f0-9]{64}(?![\s\S])/.test(objectIdentity.sha256)) denied();
    if (allowReport(Object.freeze(Object.fromEntries(binding.map(key=>[key,data[key]])))) !== true) denied();
    return Object.freeze({...Object.fromEntries(binding.map(key=>[key,data[key]])),objectIdentity,
      result:data.result,verifiedUntil:new Date(auth.expiresAtMillis).toISOString()});
  };
}

function createEmployeeCertificationHost({ db, authApi, now, storage, scanner, bindEmployeeSession, createReviewActor }) {
  if (typeof bindEmployeeSession !== 'function' || typeof createReviewActor !== 'function' || typeof now !== 'function') denied();
  const privateStorage=createPrivateCertificationStorage({...storage,now});
  const verifyScannerReport=createEmployeeScannerAdmission({...scanner,now});
  async function safe(work) {
    try { return await work(); } catch { return denied(); }
  }
  // Production host must pass the existing linked-field token binder. It wraps
  // each live Auth read inside every transaction attempt, not only at entry.
  function bind(auth) {
    const bound=bindEmployeeSession(auth,authApi,()=>Math.floor(Date.parse(now())/1000));
    if (!bound?.auth?.uid || typeof bound.authApi?.getUser !== 'function') denied();
    return bound;
  }
  const authorizeOffice = async (tx, auth) => {
    if (typeof auth?.uid !== 'string' || !/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/.test(auth.uid)) denied();
    const uid=auth.uid;
    const readProfile=async requestedUid => {
      if (uid!==requestedUid) denied();
      const snap=await tx.get(db.doc('users/'+uid));
      if (snap.exists!==true) denied();
      const profile=snap.data();
      if (profile?.uid!==uid || profile.disabled!==false || profile.accountState!=='active'
          || profile.operationLock!=null || profile.factorOperationLock!=null
          || !['office','admin'].includes(profile.role) || profile.accessLevel!==profile.role
          || (profile.role!=='admin' && profile.sensitiveVaultAccess!==true)) denied();
      return profile;
    };
    // Production supplies the existing privileged vault actor candidate with
    // this transaction's current readProfile port and its live/Auth-MFA checks.
    const profile=await readProfile(uid);
    const actor=await createReviewActor({authApi,readProfile,nowSeconds:()=>Math.floor(Date.parse(now())/1000)}).requireActor(auth);
    if (!actor || actor.uid!==uid || actor.role!==profile.role) denied();
    return {uid,allowed:true,verifiedActive:true};
  };
  const candidate = provider => createEmployeeCertificationUploadCandidate({db,authApi:provider,now,
    inspectExactObject:privateStorage.inspectExactObject,verifyScannerReport});
  const repository = provider => createEmployeeCertificationRepository({db,authApi:provider,authorizeOffice,now});
  function employee(auth, action) {
    return safe(async()=>{
      const {auth:verified,authApi:provider}=bind(auth);
      return action(verified.uid,provider);
    });
  }
  return Object.freeze({
    // These IDs must be generated by the future server handler, not accepted
    // from request bodies as authority for a new reservation.
    createPending:(auth,sid,input)=>employee(auth,(uid,p)=>repository(p).createPending(uid,sid,input)),
    reserve:(auth,sid,aid)=>employee(auth,async(uid,p)=>{
      await repository(p).reserveUpload(uid,sid,aid);
      return {submissionId:sid,uploadState:'reserved'};
    }),
    prepareUpload:(auth,sid,aid)=>employee(auth,async(uid,p)=>{
      const service=candidate(p);
      const claim=await service.claimGrant(uid,sid,aid);
      const grant=await privateStorage.prepareUpload(claim);
      await service.verifyClaim(uid,sid,aid,claim);
      return grant;
    }),
    cancelAwaitingUpload:(auth,sid)=>employee(auth,(uid,p)=>repository(p).cancelAwaitingUpload(uid,sid)),
    finalize:(auth,sid,aid,generation)=>employee(auth,(uid,p)=>candidate(p).finalize(uid,sid,aid,generation)),
    ownProjection:(auth)=>employee(auth,(uid,p)=>createEmployeeCertificationProjection({db,authApi:p,now})(uid)),
    recordScan:(request)=>safe(()=>candidate(authApi).recordScan(request)),
    approve:(auth,sid,expectedOwnerUid)=>safe(()=>repository(authApi).approve(auth,sid,expectedOwnerUid))
  });
}

module.exports={createPrivateCertificationStorage,createEmployeeScannerAdmission,createEmployeeCertificationHost};
