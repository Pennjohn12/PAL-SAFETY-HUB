'use strict';

// Inactive GCS-shaped ports; no SDK initialization or runtime entrypoint registration.
const { createHash } = require('node:crypto');
const ORIGIN = 'https://storage.googleapis.com';
const PROJECT = 'pal-safety-hub-staging';
const PATH = /^quarantine\/employeeCertifications\/[A-Za-z0-9_-]{1,128}\/[A-Za-z0-9_-]{1,128}\.(?:pdf|jpg|jpeg|png)(?![\s\S])/;
const BIND = ['authorizationId','submissionId','ownerUid','employeeId','linkVersion','lockVersion'];
const IDENTITY = ['path','generation','sha256','size','contentType'];
const CACHE = 'private, no-store, max-age=0';
const TYPES = new Set(['application/pdf','image/jpeg','image/png']);
const refuse = () => { throw Object.assign(Error('Employee staging provider unavailable.'),{code:'permission-denied'}); };
const iso = x => typeof x === 'string' && x.length === 24 && Number.isFinite(Date.parse(x)) && new Date(x).toISOString() === x;
function createEmployeeCertificationGcsPorts({bucket, bucketName, readAdmission, now}) {
  if (typeof bucketName !== 'string' || !/^pal-safety-hub-staging-[a-z0-9-]+-employee-cert$/.test(bucketName)
      || bucket?.name !== bucketName || typeof bucket.file !== 'function'
      || typeof readAdmission !== 'function' || typeof now !== 'function') refuse();
  function gate() {
    const state=readAdmission();
    if (state?.projectId !== PROJECT || state.mode !== 'synthetic-fixture-only' || state.bucketName !== bucketName) refuse();
  }
  function exact(value) {
    gate();
    if (value?.bucket !== bucketName || typeof value.path !== 'string' || !PATH.test(value.path)
        || typeof value.generation !== 'string' || !/^[1-9][0-9]{0,15}$/.test(value.generation)
        || !Number.isSafeInteger(Number(value.generation))) refuse();
    // Never pass an imprecise or latest-generation selector to the provider.
    return bucket.file(value.path,{generation:Number(value.generation)});
  }
  return Object.freeze({bucket:bucketName,uploadOrigin:ORIGIN,
    async signCreateOnly(value) {
      gate();
      const observed=now();
      if (value?.bucket!==bucketName || typeof value.path!=='string' || !PATH.test(value.path) || value.method!=='PUT'
          || value.ifGenerationMatch!=='0' || value.cacheControl!==CACHE || !TYPES.has(value.contentType)
          || !Number.isSafeInteger(value.contentLength) || value.contentLength<1 || value.contentLength>=25*1024*1024
          || !iso(observed) || !iso(value.expiresAt) || value.expiresAt<=observed
          || Date.parse(value.expiresAt)-Date.parse(observed)>900000
          || !value.metadata || Object.keys(value.metadata).length!==BIND.length
          || !BIND.every(key=>typeof value.metadata[key]==='string' && /^[A-Za-z0-9_:-]{1,128}$/.test(value.metadata[key]))) refuse();
      const extensionHeaders={'content-length':String(value.contentLength),'cache-control':CACHE,'x-goog-if-generation-match':'0'};
      for (const key of BIND) extensionHeaders['x-goog-meta-'+key.toLowerCase()]=value.metadata[key];
      const [signed]=await bucket.file(value.path).getSignedUrl({version:'v4',action:'write',
        expires:Date.parse(value.expiresAt),contentType:value.contentType,extensionHeaders});
      gate();
      const finished=now();
      if (!iso(finished) || finished<observed || finished>=value.expiresAt || typeof signed!=='string' || signed.length>4096) refuse();
      const url=new URL(signed);
      const allowedHeaders=['host','content-type',...Object.keys(extensionHeaders)].sort().join(';');
      if (url.origin!==ORIGIN || url.pathname!=='/'+bucketName+'/'+value.path || url.username || url.password || url.hash
          || url.searchParams.getAll('X-Goog-SignedHeaders').length!==1
          || url.searchParams.get('X-Goog-SignedHeaders')!==allowedHeaders
          || !url.searchParams.get('X-Goog-Signature')) refuse();
      return {...value,url:url.href};
    },
    async readGenerationMetadata(locator) {
      const [meta]=await exact(locator).getMetadata();
      gate();
      if (meta?.bucket!==bucketName || meta.name!==locator.path || meta.generation!==locator.generation
          || !/^[1-9][0-9]{0,7}$/.test(meta.size) || typeof meta.size!=='string'
          || meta.cacheControl!==CACHE || meta.contentEncoding || !iso(meta.timeCreated)
          || !TYPES.has(meta.contentType) || !meta.metadata) refuse();
      const custom=Object.fromEntries(BIND.map(key=>[key,meta.metadata[key.toLowerCase()]]));
      if (!BIND.every(key=>typeof custom[key]==='string')) refuse();
      return {...locator,size:Number(meta.size),contentType:meta.contentType,createdAt:meta.timeCreated,custom};
    },
    async streamGeneration(locator) {
      const chunks=exact(locator).createReadStream({validation:'crc32c',decompress:false});
      if (typeof chunks?.[Symbol.asyncIterator]!=='function') refuse();
      return {...locator,chunks};
    }
  });
}

// No scanner daemon, credential, scheduling trigger or HTTP sender here.
// Only a trusted dispatcher may pass the exact durable queued job; the
// authenticated callback still verifies every binding before recording.
function createEmployeeCertificationScanWorker({ports, readJob, scanBytes, sendVerifiedReport, requireAdmission}) {
  if (typeof ports?.readGenerationMetadata!=='function' || typeof ports?.streamGeneration!=='function'
      || [readJob,scanBytes,sendVerifiedReport,requireAdmission].some(x=>typeof x!=='function')) refuse();
  function admitted() { if (requireAdmission()!==true) refuse(); }
  async function work(submissionId) {
    admitted();
    if (typeof submissionId!=='string' || !/^[A-Za-z0-9_-]{1,128}$/.test(submissionId)) refuse();
    const job=await readJob(submissionId);
    admitted();
    if (job?.submissionId!==submissionId || job.state!=='queued' || job.version!==1
        || !BIND.every(k=>k==='linkVersion'||k==='lockVersion'
          ? Number.isSafeInteger(job[k]) && job[k]>0 : typeof job[k]==='string' && /^[A-Za-z0-9_:-]{1,128}$/.test(job[k]))) refuse();
    const marks=Object.fromEntries(BIND.map(k=>[k,job[k]]));
    const objectIdentity=Object.freeze(Object.fromEntries(IDENTITY.map(k=>[k,job.objectIdentity?.[k]])));
    const {path,generation,size,sha256,contentType}=objectIdentity;
    if (typeof path!=='string' || !PATH.test(path) || path.split('/')[2]!==marks.employeeId
        || path.split('/')[3].split('.')[0]!==submissionId
        || !Number.isSafeInteger(size) || size<1 || size>=25*1024*1024
        || typeof sha256!=='string' || !/^[a-f0-9]{64}$/.test(sha256) || !TYPES.has(contentType)) refuse();
    const locator=Object.freeze({bucket:ports.bucket,path,generation});
    const meta=await ports.readGenerationMetadata(locator);
    if (meta?.bucket!==ports.bucket || meta.path!==path || meta.generation!==generation || meta.size!==size
        || meta.contentType!==contentType || !BIND.every(k=>meta.custom?.[k]===String(marks[k]))) refuse();
    const opened=await ports.streamGeneration(locator);
    if (opened?.bucket!==ports.bucket || opened.path!==path || opened.generation!==generation) refuse();
    const bytes=Buffer.alloc(size);
    const hash=createHash('sha256');
    let count=0;
    for await (const chunk of opened.chunks) {
      if (!(chunk instanceof Uint8Array) || !chunk.byteLength || chunk.byteLength>size-count) refuse();
      bytes.set(chunk,count);
      hash.update(chunk);
      count+=chunk.byteLength;
    }
    if (count!==size || hash.digest('hex')!==sha256) refuse();
    admitted();
    const result=await scanBytes(bytes);
    admitted();
    if (!['clean','infected','error'].includes(result)) refuse();
    await sendVerifiedReport(Object.freeze({kind:'employee-certification-source-scan-v1',...marks,objectIdentity,result}));
    return {submissionId,reported:true};
  }
  return Object.freeze({async run(submissionId) {
    try { return await work(submissionId); } catch { return refuse(); }
  }});
}

module.exports={createEmployeeCertificationGcsPorts,createEmployeeCertificationScanWorker};
