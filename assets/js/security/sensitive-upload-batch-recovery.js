// Same-page payroll upload recovery only. No persistence, IO, grants, retry or
// reload claim. Existing upload helper supplies the server quarantine receipt.
export function createSensitiveUploadBatchRecovery({captureContext, readFile, clearFile, upload, reconcile}) {
  if ([captureContext, readFile, clearFile, upload].some(port => typeof port !== 'function')) throw Error('Upload recovery unavailable.');
  if (reconcile !== undefined && typeof reconcile !== 'function') throw Error('Upload recovery unavailable.');
  const records = new Map(); let running = false, generation = 0;
  const fail = message => {const error = Error(message); error.code = 'pal/upload-recovery-required'; error.palUploadStage = 'packet'; throw error;};
  const current = context => {try {return context?.current() === true;} catch {return false;}};
  function valid(receipt) {
    return receipt?.status === 'quarantined' && receipt.record?.securityStatus === 'quarantined'
      && receipt.record?.malwareScanStatus === 'pending' && receipt.record?.downloadable === false
      && typeof receipt.record.path === 'string' && receipt.record.path.length > 0
      && Number.isSafeInteger(receipt.totalCount) && receipt.totalCount > 0;
  }
  function retire(inputId, record, context) {
    // Never erase a replacement File selected while the original was uploading.
    // Failed DOM retirement retains the confirmed receipt, so another Save does
    // not upload that same selected File again.
    if (!current(context) || !current(record.context)) return;
    try {
      if (readFile(inputId) === record.file) clearFile(inputId, record.file);
      if (readFile(inputId) !== record.file) delete record.file;
    } catch {}
  }
  return Object.freeze({
    invalidate() {
      ++generation;
      for (const [inputId, record] of records) {
        if (record.state === 'confirmed' && record.file === undefined) {records.delete(inputId); continue;}
        record.state = 'unconfirmed'; delete record.file; delete record.receipt; delete record.context;
      }
    },
    async reconcile() {
      if (running || typeof reconcile !== 'function') fail('Upload confirmation is unavailable.');
      running = true;
      try {
        const pending = [...records.entries()].filter(([, record]) => record.state !== 'confirmed');
        if (pending.length !== 1) fail('No single original upload is available for confirmation.');
        const [inputId, record] = pending[0], epoch = generation;
        const live = () => {
          if (epoch !== generation || records.get(inputId) !== record || !current(record.context)) return false;
          const file = readFile(inputId);
          return epoch === generation && records.get(inputId) === record && record.state === 'unconfirmed' && file === record.file;
        };
        if (!live()) fail('The original upload selection or session changed.');
        // Only the constructor-bound validated reader can supply this receipt.
        // No public receipt argument and no upload or reset path are provided.
        const receipt = await reconcile(inputId, record.attempt);
        if (!live() || !valid(receipt) || !live()) fail('The original upload remains unconfirmed.');
        record.state = 'confirmed'; record.receipt = receipt;
        retire(inputId, record, record.context);
        return receipt;
      } finally { running = false; }
    },
    async run(inputs, notes = '', onProgress) {
    if (running) fail('An upload batch is already running. Keep this page open.');
    running = true;
    try {
      const context = captureContext(), epoch = generation;
      if (!current(context)) fail('The intake session changed. Ask PAL Office to check the upload status.');
      if (!Array.isArray(inputs)) fail('The upload selection is unavailable.');
      const selected = inputs.map(([inputId, label]) => ({inputId, label, file: readFile(inputId)})).filter(item => item.file);
      if (new Set(selected.map(item => item.inputId)).size !== selected.length) fail('The upload selection is ambiguous.');
      // An unknown outcome is not permission to mint another grant, even if the
      // user changes or clears the selection. Only server reconciliation can
      // resolve it; this module deliberately supplies no local reset/unlock.
      if ([...records.values()].some(record => record.state !== 'confirmed')) fail('An earlier upload is unconfirmed. Keep the file and ask PAL Office to check it before uploading again.');
      const receipts = [];
      for (const item of selected) {
        if (epoch !== generation || !current(context)) fail('The intake session changed. Saved and unconfirmed files need PAL Office review.');
        const prior = records.get(item.inputId);
        if (prior && !current(prior.context)) fail('The intake session changed. Ask PAL Office to check the earlier upload.');
        if (readFile(item.inputId) !== item.file) fail('The selected file changed. No replacement file was uploaded.');
        if (prior?.state === 'confirmed' && prior.file === item.file) {
          retire(item.inputId, prior, context); receipts.push(prior.receipt); continue;
        }
        const record = {state: 'unconfirmed', context, file: item.file, attempt: Object.freeze({})}; records.set(item.inputId, record);
        const receipt = await upload(item.inputId, item.label, 'payrollIdUploads', '', notes, (...args) => {
          if (epoch === generation && current(context) && typeof onProgress === 'function') onProgress(...args);
        }, record.attempt);
        if (epoch !== generation || !current(context)) fail('The intake session changed after upload. Ask PAL Office to check the file.');
        if (!valid(receipt)) fail('The upload receipt is unconfirmed. Keep the selected file for PAL Office review.');
        record.state = 'confirmed'; record.receipt = receipt; record.file = item.file;
        retire(item.inputId, record, context); receipts.push(receipt);
      }
      return Object.freeze(receipts);
    } finally {running = false;}
  }});
}
