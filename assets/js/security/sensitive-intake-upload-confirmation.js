// Inactive same-page candidate. No storage, timers, upload, grant or automatic retry.
// A historical receipt confirms the original commit, never current scan/release.
const fail = () => { throw Object.assign(Error('The protected upload remains unconfirmed.'), {code: 'pal/upload-recovery-required', palUploadStage: 'packet'}); };
function fields(value, keys, exact = true) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    ) return fail();
  const own = Reflect.ownKeys(value);
  if (own.length > 32 || (exact && own.length !== keys.length)) return fail();
  const copy = {};
  for (const key of keys) {
    const d = Object.getOwnPropertyDescriptor(value, key);
    if (!d?.enumerable || !Object.hasOwn(d, 'value')) return fail();
    copy[key] = d.value;
  }
  return copy;
}
const id = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,180}$/.test(value);
export function createSensitiveIntakeUploadConfirmation({captureContext, readFile, finalize, confirm}) {
  if ([captureContext, readFile, finalize, confirm].some(fn => typeof fn !== 'function')) return fail();
  const records = new Map(), usedGrants = new Set(); let busy = false, preparing = false, invalidated = false;
  function live(record, reserved = true) {
    try {
      const owned = () => !invalidated && (!reserved || records.get(record.inputId) === record);
      if (!owned() || record.context.current() !== true || !owned()) return false;
      const selected = readFile(record.inputId);
      return owned() && selected === record.file;
    }
    catch { return false; }
  }
  function receipt(raw, record, historical) {
    // First-finalizer response may include its scan-queue status. Only the safe
    // public projection is returned; readback requires the exact reader shape.
    const r = historical ? fields(raw, ['status','scanQueueStatus','replayed','totalCount','record']) : fields(raw, ['status','totalCount','record'], false);
    if (!r || r.status !== 'quarantined' || !Number.isSafeInteger(r.totalCount) || r.totalCount < 1 || r.totalCount > 12
      || (historical && (r.replayed !== true || r.scanQueueStatus !== 'check-current-status'))) return fail();
    const item = fields(r.record, ['path','securityStatus','malwareScanStatus','downloadable'], historical);
    if (!item || item.path !== record.path || item.securityStatus !== 'quarantined' || item.malwareScanStatus !== 'pending' || item.downloadable !== false) return fail();
    return Object.freeze({status:'quarantined', ...(historical ? {replayed:true,scanQueueStatus:'check-current-status'} : {}), totalCount:r.totalCount,
      record:Object.freeze({path:record.path,securityStatus:'quarantined',malwareScanStatus:'pending',downloadable:false})});
  }
  async function dispatch(record, historical) {
    if (busy) return fail();
    busy = true;
    try {
      if (!live(record)) return fail();
      // No catch/retry: uncertainty remains recorded even if the response is lost.
      const raw = await (historical ? confirm : finalize)(record.request, () => live(record));
      if (!live(record)) return fail();
      const result = receipt(raw, record, historical);
      if (!live(record)) return fail();
      record.receipt = result; delete record.request;
      return result;
    } catch { return fail(); }
    finally { busy = false; }
  }
  return Object.freeze({
    async finalizeOnce(input, attempt) {
      if (invalidated || busy || preparing) return fail();
      preparing = true;
      try {
      const {inputId,file,path,request} = fields(input, ['inputId','file','path','request']);
      const prior = records.get(inputId);
      if (!id(inputId) || !file || typeof file !== 'object' || (!prior && records.size >= 12)
        || (prior && (!prior.receipt || prior.file === file))) return fail();
      const context = fields(captureContext(), ['intakeId','token','current']);
      const r = fields(request, ['intakeId','token','authorizationId','grantToken','expirationDate','notes']);
      if (!id(r.intakeId) || !id(r.authorizationId) || r.authorizationId.length < 8 || r.intakeId !== context.intakeId || r.token !== context.token
        || typeof context.current !== 'function' || [r.token,r.grantToken].some(v => typeof v !== 'string' || !v || v.length > 4096 || /[\0\r\n]/.test(v))
        || typeof r.expirationDate !== 'string' || r.expirationDate.length > 20 || /[\0\r\n]/.test(r.expirationDate)
        || typeof r.notes !== 'string' || r.notes.length > 1200 || r.notes.includes('\0')
        || typeof path !== 'string' || !new RegExp('^quarantine/newHireIntakes/'+r.intakeId+'/payrollIdUploads/'+r.authorizationId+'\\.(pdf|jpg|jpeg|png|webp|heic|heif)$').test(path)) return fail();
      if (prior && (prior.path === path || prior.authorizationId === r.authorizationId || prior.context.intakeId !== context.intakeId
        || prior.context.token !== context.token || prior.context.current() !== true || invalidated || records.get(inputId) !== prior)) return fail();
      const grantKey = r.intakeId + '/' + r.authorizationId;
      if (usedGrants.has(grantKey) || usedGrants.size >= 12) return fail();
      const record = {inputId,file,path,attempt,authorizationId:r.authorizationId,context:Object.freeze(context),request:Object.freeze(r)};
      if (!live(record, false) || (prior && records.get(inputId) !== prior)) return fail();
      usedGrants.add(grantKey);
      records.set(inputId, record); // Before first dispatch, so uncertainty never rearms finalization.
      return dispatch(record, false);
      } catch { return fail(); } finally { preparing = false; }
    },
    async confirm(inputId, attempt) {
      const record = records.get(inputId);
      if (!record || record.attempt !== attempt || busy || preparing || !live(record)) return fail();
      if (record.receipt) return record.receipt;
      return dispatch(record, true); // Explicit caller action only; zero mutation ports.
    },
    invalidate() { invalidated = true; records.clear(); }
  });
}

export function createSensitiveIntakeUploadConfirmationSdkPort({app,getFunctions,httpsCallable,readActivationMode}) {
  if ([getFunctions,httpsCallable,readActivationMode].some(fn => typeof fn !== 'function')) return fail();
  return async (request, current) => {
    const gate = () => { if (typeof current !== 'function' || current() !== true || readActivationMode() !== 'enabled'
      || app?.options?.projectId !== 'pal-safety-hub-staging' || current() !== true) return fail(); };
    gate(); const functions = getFunctions(app,'us-central1'); gate();
    const callable = httpsCallable(functions,'confirmPublicIntakeUploadV2'); gate();
    const response = await callable(request); gate(); const data = fields(response,['data']).data; gate(); return data;
  };
}
