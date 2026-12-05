'use strict';

// Offline transport adapter for two distinct, IAM-private services.
// Callers must supply a provider-verified user context, an independently
// verified worker invoker, and bounded rawBody from the framework parser.
// No SDK initialization, listener, deployment registration or environment lookup.
const HOST = Object.freeze({
  '/employee-cert/pending':'createPending',
  '/employee-cert/reserve':'reserve',
  '/employee-cert/prepare':'prepareUpload',
  '/employee-cert/finalize':'finalize',
  '/employee-cert/own':'ownProjection',
  '/office/employee-cert/approve':'approve'
});
const WORKER = '/private/employee-cert/scan';
const REPORT = '/private/employee-cert/report';
const deny = () => { throw new Error('Employee staging transport denied.'); };
const ID = /^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const generic = Object.freeze({error:'Employee staging operation unavailable.'});

function createEmployeeCertificationStagingHttp({ role, bridge, requireAdmission = () => false,
  verifyUserContext, verifyWorkerInvoker }) {
  const host=role==='host', worker=role==='worker';
  if ((!host && !worker) || typeof requireAdmission!=='function'
      || (host && (typeof verifyUserContext!=='function' || typeof bridge?.recordScan!=='function'
        || !Object.values(HOST).every(k=>typeof bridge[k]==='function')))
      || (worker && (typeof verifyWorkerInvoker!=='function' || typeof bridge?.runQueuedScan!=='function'))) deny();
  function gate() { if (requireAdmission(role)!==true) deny(); }
  return async function employeeCertStagingHttp(req,res) {
    let status=403, result=generic;
    try {
      gate();
      const path=req?.path;
      if (req?.method!=='POST' || typeof path!=='string' || req.originalUrl!==path
          || req.headers?.['content-type']!=='application/json' || !Buffer.isBuffer(req.rawBody)
          || !req.rawBody.length || req.rawBody.length>8192) deny();
      const rawBody=Buffer.from(req.rawBody);
      if (host && path===REPORT) {
        // Reporter authentication occurs in recordScan; there is no user or
        // "clean=true" fallback. Pass only bytes and provider raw headers.
        if (!Array.isArray(req.rawHeaders) || req.rawHeaders.length>256) deny();
        result=await bridge.recordScan({method:'POST',rawBody,rawHeaders:[...req.rawHeaders]});
      } else {
        if ((host && !Object.hasOwn(HOST,path)) || (worker && path!==WORKER)) deny();
        const data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(rawBody));
        if (!data || Object.getPrototypeOf(data)!==Object.prototype) deny();
        if (host) {
          // Verify the actual framework request; do not derive auth from raw
          // JSON, forward it to the bridge, or mix it with invoker identity.
          const auth=await verifyUserContext(req);
          gate();
          if (typeof auth?.uid!=='string' || !auth.token) deny();
          result=await bridge[HOST[path]]({auth,data});
        } else {
          if (Reflect.ownKeys(data).length!==1 || typeof data.submissionId!=='string'
              || !ID.test(data.submissionId) || await verifyWorkerInvoker(req)!==true) deny();
          gate();
          result=await bridge.runQueuedScan(data.submissionId);
        }
      }
      gate();status=200;
    } catch { result=generic; }
    // Grant responses are sensitive; never cache or include raw provider errors.
    res.setHeader('Cache-Control','private, no-store, max-age=0');
    res.setHeader('Content-Type','application/json; charset=utf-8');
    res.setHeader('X-Content-Type-Options','nosniff');
    res.statusCode=status;
    res.end(JSON.stringify(result));
  };
}
module.exports={createEmployeeCertificationStagingHttp};
