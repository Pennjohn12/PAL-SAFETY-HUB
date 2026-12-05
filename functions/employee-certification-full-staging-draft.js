'use strict';

// Unregistered full-run bridge. Only verified framework request.auth may be
// supplied for employee/Office methods. The scanner request goes directly
// through the host's cryptographic scanner verifier. No provider initializes.
const {createEmployeeCertificationHost}=require('./employee-certification-host-candidate');
const {createEmployeeCertificationGcsPorts,createEmployeeCertificationScanWorker}=require('./employee-certification-staging-providers');
const PROJECT='pal-safety-hub-staging';
const SERVICE='pal-employee-cert-validation';
const id=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const uid=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const deny=()=>{throw Object.assign(Error('Employee staging validation unavailable.'),{code:'permission-denied'});};
function millis(value) {
  if (typeof value!=='string' || value.length!==24) deny();
  const ms=Date.parse(value);
  if (!Number.isFinite(ms) || new Date(ms).toISOString()!==value) deny();
  return ms;
}
function data(request,keys) {
  const payload=request?.data ?? {};
  if (Object.getPrototypeOf(payload)!==Object.prototype || Reflect.ownKeys(payload).length!==keys.length
     || !keys.every(k=>Object.hasOwn(payload,k))) deny();
  return payload;
}
function createEmployeeCertificationFullStagingDraft({ now, readRuntime = () => null, fixtures, officeUid,
  bucket, bucketName, db, authApi, bindEmployeeSession, createReviewActor, scanner,
  readJob, scanBytes, sendVerifiedReport }={}) {
  if (typeof now!=='function' || typeof readRuntime!=='function' || typeof officeUid!=='string' || !uid.test(officeUid)
      || !Array.isArray(fixtures) || fixtures.length!==2) deny();
  const pinned=fixtures.map(row=>{
    if (typeof row?.ownerUid!=='string' || !uid.test(row.ownerUid) || row.ownerUid===officeUid
        || !['employeeId','submissionId','authorizationId'].every(k=>typeof row[k]==='string' && id.test(row[k]))) deny();
    return Object.freeze({ownerUid:row.ownerUid,employeeId:row.employeeId,submissionId:row.submissionId,authorizationId:row.authorizationId});
  });
  for (const key of Object.keys(pinned[0])) if (pinned[0][key]===pinned[1][key]) deny();
  function gate() {
    const state=readRuntime();
    if (state?.projectId!==PROJECT || state.serviceId!==SERVICE || state.mode!=='synthetic-fixture-only'
        || state.bucketName!==bucketName) deny();
    const open=millis(state.startsAt), close=millis(state.expiresAt), checked=millis(now());
    if (checked<open || checked>=close || close-open>25*60000) deny();
    return {projectId:PROJECT,mode:state.mode,bucketName};
  }
  function matches(row, report) {
    return ['ownerUid','employeeId','submissionId','authorizationId'].every(k=>row[k]===report[k]);
  }
  const storage=createEmployeeCertificationGcsPorts({bucket,bucketName,now,readAdmission:gate});
  // Fence the existing live-linked session to the pinned employee record as
  // well as UID. A dedicated synthetic data plane is still mandatory.
  function scopedSession(auth, provider, clock) {
    const linked=bindEmployeeSession(auth,provider,clock);
    const fixture=pinned.find(row=>row.ownerUid===linked?.auth?.uid);
    if (!fixture) deny();
    return Object.freeze({auth:linked.auth,authApi:Object.freeze({async getUser(actorUid) {
      gate();
      if (actorUid!==fixture.ownerUid) deny();
      // The provider composition must restrict Firestore via scopedDb below.
      return linked.authApi.getUser(actorUid);
    }})});
  }
  const allowedObjects = new Set([...pinned.flatMap(f=>[
    'users/'+f.ownerUid,'employeeIdentityLinks/'+f.ownerUid,'employeeIdentityClaims/'+f.employeeId,
    'employees/'+f.employeeId,'employeeCertificationSubmissions/'+f.submissionId,
    'employeeCertificationUploadAuthorizations/'+f.authorizationId,'employeeCertificationScanEvidence/'+f.submissionId,
    'employeeCertificationScanJobs/'+f.submissionId,'employeeCertificationAudit/'+f.submissionId]),'users/'+officeUid]);
  const readCollections=new Set(['employees','employeeIdentityLinks','employeeCertificationSubmissions']);
  // Belt-and-suspenders allowlist, not a replacement for a database and provider
  // identity that cannot access real records. Synthetic links have no intake.
  const docs=new WeakSet(), queries=new WeakSet();
  function doc(path) {
    gate();
    if (!allowedObjects.has(path)) deny();
    const ref=db.doc(path);
    docs.add(ref);
    return ref;
  }
  function query(name, value) {
    gate();
    const result={
      where:(key,operator,entry)=>query(name,value.where(key,operator,entry)),
      limit:count=>{const ref=value.limit(count);queries.add(ref);return ref;},
      doc:id=>doc(name+'/'+id)
    };
    return Object.freeze(result);
  }
  const scopedDb=Object.freeze({
    doc,
    collection(name) {
      gate();
      if (!readCollections.has(name) && ![...allowedObjects].some(path=>path.startsWith(name+'/'))) deny();
      if (!readCollections.has(name)) return Object.freeze({doc:id=>doc(name+'/'+id)});
      return query(name,db.collection(name));
    },
    runTransaction(callback) {
      gate();
      return db.runTransaction(tx=>callback(Object.freeze({
        async get(ref) {
          gate();
          if (!docs.has(ref) && !queries.has(ref)) deny();
          const snap=await tx.get(ref);
          gate();
          if (queries.has(ref)) {
            if (!Array.isArray(snap.docs) || snap.size!==snap.docs.length
                || !snap.docs.every(row=>allowedObjects.has(row.ref?.path))) deny();
          } else if (String(ref.path).startsWith('employeeIdentityLinks/') && snap.exists===true) {
            const fixture=pinned.find(row=>'employeeIdentityLinks/'+row.ownerUid===ref.path);
            const link=snap.data();
            if (!fixture || link?.employeeId!==fixture.employeeId || link.intakeId!=='') deny();
          }
          return snap;
        },
        create(ref,value) {gate();if(!docs.has(ref) || !String(ref.path).startsWith('employeeCertification')) deny();return tx.create(ref,value);},
        update(ref,value) {gate();if(!docs.has(ref) || !/^(employeeCertification|employees\/)/.test(String(ref.path))) deny();return tx.update(ref,value);}
      })));
    }
  });
  const host=createEmployeeCertificationHost({db:scopedDb,authApi,now,storage,bindEmployeeSession:scopedSession,createReviewActor,
    scanner:{...scanner,allowReport:report=>{gate();return pinned.some(row=>matches(row,report));}}
  });
  const worker=createEmployeeCertificationScanWorker({ports:storage,scanBytes,sendVerifiedReport,
    requireAdmission:()=>{gate();return true;},
    async readJob(sid) {
      const fixture=pinned.find(row=>row.submissionId===sid);
      if (!fixture) deny();
      const job=await readJob(sid);
      if (!matches(fixture,job??{})) deny();
      return job;
    }
  });
  async function safe(fn) { try {gate();return await fn();} catch { return deny(); } }
  function employee(request,fn) {
    return safe(()=>{
      const auth=request?.auth;
      const fixture=pinned.find(row=>row.ownerUid===auth?.uid);
      if (!fixture) deny();
      return fn(auth,fixture);
    });
  }
  return Object.freeze({
    createPending:(r)=>employee(r,(auth,f)=>host.createPending(auth,f.submissionId,data(r,['certificate']).certificate)),
    reserve:(r)=>employee(r,(auth,f)=>{data(r,[]);return host.reserve(auth,f.submissionId,f.authorizationId);}),
    prepareUpload:(r)=>employee(r,(auth,f)=>{data(r,[]);return host.prepareUpload(auth,f.submissionId,f.authorizationId);}),
    finalize:(r)=>employee(r,(auth,f)=>host.finalize(auth,f.submissionId,f.authorizationId,data(r,['generation']).generation)),
    ownProjection:(r)=>employee(r,(auth)=>{data(r,[]);return host.ownProjection(auth);}),
    approve:(r)=>safe(()=>{
      const auth=r?.auth, {submissionId}=data(r,['submissionId']);
      const fixture=pinned.find(row=>row.submissionId===submissionId);
      if (auth?.uid!==officeUid || !fixture) deny();
      return host.approve(auth,fixture.submissionId,fixture.ownerUid);
    }),
    recordScan:(r)=>safe(()=>host.recordScan(r)),
    // Private worker dispatch only. Never register as an employee callable.
    runQueuedScan:(id)=>safe(()=>worker.run(id))
  });
}
module.exports={createEmployeeCertificationFullStagingDraft};
