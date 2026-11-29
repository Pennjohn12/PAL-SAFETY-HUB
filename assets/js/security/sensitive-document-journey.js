// App-only orchestration. The existing helpers own capability/Auth/MFA checks,
// scanner truth, approval policy, audit writes and signed-URL publication.
// Construction is inert. Every operation below requires an explicit UI action.
export function createSensitiveDocumentJourney(ports) {
  const names = ['captureUploadContext', 'captureReviewContext', 'upload', 'loadStatus',
    'loadApprovals', 'approve', 'requestDownload', 'requestReview', 'publish'];
  if (!ports || names.some(name => typeof ports[name] !== 'function')) throw Error('Document journey unavailable.');
  const recovery = ports.approvalRecovery;
  if (recovery !== undefined && ['begin', 'acknowledge', 'recover', 'clear', 'invalidate'].some(name => typeof recovery?.[name] !== 'function')) throw Error('Document journey unavailable.');
  const lanes = {upload: {epoch: 0, pending: new Map()}, review: {epoch: 0, pending: new Map()}};
  const empty = lane => Object.freeze({lane, phase: 'idle', message: 'Protected document status has not been loaded.'});
  for (const lane of Object.keys(lanes)) lanes[lane].state = empty(lane);
  let files = new Map(), approvals = new Map(), reviewContext, reviewMutationVersion = 0;
  function show(lane, phase, message, extra = {}) {
    const state = Object.freeze({lane, phase, message, ...extra});
    lanes[lane].state = state;
    try { ports.publish(state); } catch {} // A view failure never repeats a write.
    return state;
  }
  function resetReview() { files = new Map(); approvals = new Map(); reviewContext = undefined; }
  function clear(lane = 'review') {
    if (!Object.hasOwn(lanes, lane)) return;
    ++lanes[lane].epoch;
    if (lane === 'review') { resetReview(); recovery?.clear(); }
    show(lane, 'idle', empty(lane).message);
  }
  function capture(lane, adminOnly = false) {
    const context = lane === 'upload' ? ports.captureUploadContext() : ports.captureReviewContext(adminOnly);
    if (!context || typeof context.current !== 'function' || context.current() !== true) return;
    return context;
  }
  function contextCurrent(context) { try { return context?.current() === true; } catch { return false; } }
  function reviewFresh() {
    if (contextCurrent(reviewContext)) return true;
    resetReview(); return false;
  }
  function pathFrom(encoded) {
    if (typeof encoded !== 'string') throw Error();
    const path = decodeURIComponent(encoded);
    if (!path || path.length > 1024 || /[\r\n\0]/.test(path)) throw Error();
    return path;
  }
  function id(value) { return typeof value === 'string' && /^[A-Za-z0-9_-]{1,180}$/.test(value) && !/[\r\n]/.test(value); }
  async function run(lane, key, action, accept, {adminOnly = false, upload = false, reviewMutation = false, reviewRead = false} = {}) {
    const slot = lanes[lane];
    // A repeated click while the exact action is in flight does not resend it.
    if (slot.pending.has(key)) {
      if (upload) throw Error('This file is already being uploaded. Keep it selected until confirmation.');
      return;
    }
    if (lane === 'review') recovery?.invalidate();
    let context;
    try { context = capture(lane, adminOnly); } catch {}
    if (!context) {
      clear(lane);
      if (upload) throw Error('The intake session changed. The upload remains unconfirmed.');
      return;
    }
    if (reviewMutation) ++reviewMutationVersion;
    const operation = {key, epoch: ++slot.epoch, reviewMutation, readVersion: reviewMutationVersion}; slot.pending.set(key, operation);
    const current = () => slot.epoch === operation.epoch && contextCurrent(context);
    try {
      const value = await action();
      if (!current()) {
        if (upload) throw Error('The intake session changed. The upload remains unconfirmed.');
        return;
      }
      // A read that overlapped a mutation cannot reconcile its outcome, even
      // when its response arrives after that mutation. Keep newer UI intent,
      // but never rearm file/approval buttons from this intermediate snapshot.
      if (reviewRead && (operation.readVersion !== reviewMutationVersion
        || [...slot.pending.values()].some(pending => pending.reviewMutation))) {
        resetReview();
        return show('review', 'refresh-required', 'A protected-document action overlapped this refresh. Wait for it to finish, then refresh protected status or approvals again.');
      }
      return accept(value, context);
    } catch (error) {
      if (current()) {
        if (lane === 'review') { resetReview(); recovery?.invalidate(); }
        show(lane, 'unconfirmed', upload
          ? 'Upload confirmation is unavailable. Keep the selected file and ask PAL Office to check its status.'
          : 'This action was not confirmed. Refresh protected status or approvals before another explicit action.');
      }
      if (upload) throw error;
    } finally {
      if (reviewMutation) ++reviewMutationVersion;
      if (slot.pending.get(key) === operation) slot.pending.delete(key);
    }
  }
  function scanPhase(file) {
    if (file.malwareScanStatus === 'pending') return 'held';
    if (file.malwareScanStatus === 'scanning') return 'scanning';
    if (file.malwareScanStatus === 'clean' && (file.falsePositiveReviewRequired !== true || file.falsePositiveApproved === true)) return 'clean';
    return 'locked';
  }
  function acceptFiles(rows, context) {
    if (!Array.isArray(rows)) throw Error();
    const next = new Map(), counts = {held: 0, scanning: 0, clean: 0, locked: 0};
    for (const file of rows) {
      const path = pathFrom(encodeURIComponent(file?.path ?? ''));
      if (next.has(path)) throw Error();
      const phase = scanPhase(file); counts[phase]++;
      next.set(path, Object.freeze({phase}));
    }
    files = next; approvals = new Map(); reviewContext = context;
    return counts;
  }
  function acceptApprovals(rows, context) {
    if (!Array.isArray(rows)) throw Error();
    const next = new Map();
    for (const row of rows) {
      if (!id(row.id) || !['download', 'false-positive'].includes(row.kind) || next.has(row.kind + ':' + row.id)) throw Error();
      next.set(row.kind + ':' + row.id, true);
    }
    approvals = next; files = new Map(); reviewContext = context;
    return next.size;
  }
  return Object.freeze({
    clear,
    recoverApproval() { if (lanes.review.pending.size === 0) return recovery?.recover(); },
    // Public upload results are never used as reviewer authority or scan truth.
    upload(...args) {
      return run('upload', String(args[0]), () => ports.upload(...args), receipt => {
        if (receipt === null) return null; // Existing multi-input form skips empty inputs.
        if (receipt?.status !== 'quarantined' || receipt.record?.securityStatus !== 'quarantined'
          || receipt.record?.downloadable !== false || receipt.record?.malwareScanStatus !== 'pending'
          || typeof receipt.record?.path !== 'string' || !receipt.record.path
          || !Number.isSafeInteger(receipt.totalCount) || receipt.totalCount < 1) throw Error('The protected upload was not confirmed.');
        show('upload', 'held', 'File saved to safe holding. The malware check is pending; the file cannot be opened.');
        return receipt;
      }, {upload: true});
    },
    loadStatus() {
      return run('review', 'status', () => ports.loadStatus(), (result, context) => {
        if (result?.status !== 'loaded') throw Error();
        const counts = acceptFiles(result.files, context);
        return show('review', 'status', files.size
          ? `${counts.held + counts.scanning} waiting for scan; ${counts.locked} locked for review; ${counts.clean} clean and ready to request authorization.`
          : 'No protected documents are recorded for this intake.', {counts: Object.freeze(counts)});
      }, {reviewRead: true});
    },
    loadApprovals() {
      return run('review', 'queue', () => ports.loadApprovals(), (result, context) => {
        if (result?.status !== 'loaded') throw Error();
        const count = acceptApprovals(result.approvals, context);
        return show('review', 'approvals', count ? 'Independent Admin approval is needed for the listed requests.' : 'No pending protected-document approvals.', {count});
      }, {adminOnly: true, reviewRead: true});
    },
    approve(kind, approvalId) {
      if (!reviewFresh() || !approvals.has(kind + ':' + approvalId)) return Promise.resolve();
      return run('review', 'approve:' + kind + ':' + approvalId, () => ports.approve(kind, approvalId), (result, context) => {
        if (result?.status !== 'approved') throw Error();
        resetReview();
        if (result.approvals !== undefined) acceptApprovals(result.approvals, context);
        return show('review', 'approved', 'Independent approval recorded. The original requester must refresh file status and explicitly request the download.');
      }, {adminOnly: true, reviewMutation: true});
    },
    requestDownload(encodedPath) {
      let path; try { path = pathFrom(encodedPath); } catch { return Promise.resolve(); }
      if (!reviewFresh() || files.get(path)?.phase !== 'clean') return Promise.resolve();
      let recoveryTicket;
      return run('review', 'download:' + path, () => {
        recoveryTicket = recovery?.begin(path);
        return ports.requestDownload(encodedPath);
      }, (result, context) => {
        if (result?.status === 'approval-required' && id(result.approvalId)) {
          // The Office requester cannot load the Admin-only queue. Retire the
          // acknowledged file action even when no queue is returned, so another
          // click cannot enqueue the same approval again without explicit status
          // readback. This is not persistent or server-side idempotency.
          recovery?.acknowledge(recoveryTicket, {status: result.status, approvalId: result.approvalId});
          files.delete(path);
          if (result.approvals !== undefined) acceptApprovals(result.approvals, context);
          return show('review', 'approval-required', 'A different Admin must approve this download. The file has not been opened. Refresh protected status after approval before requesting it again.');
        }
        if (!['open-requested', 'open-unconfirmed'].includes(result?.status)) throw Error();
        // A settled open attempt may have consumed the one-use approval. Retire
        // this stale file action for both confirmed and unconfirmed browser opens.
        files.delete(path);
        // URL handling and final account/file race checks stay in the existing helper.
        return show('review', result.status, result.status === 'open-requested'
          ? 'Access was authorized and an open request was sent to the browser. Delivery has not been verified.'
          : 'Access was authorized, but opening the file is unconfirmed. No automatic retry was made.');
      }, {reviewMutation: true});
    },
    requestReview(encodedPath) {
      let path; try { path = pathFrom(encodedPath); } catch { return Promise.resolve(); }
      if (!reviewFresh() || files.get(path)?.phase !== 'locked') return Promise.resolve();
      return run('review', 'rescan:' + path, () => ports.requestReview(encodedPath), (result, context) => {
        if (result?.status !== 'pending-rescan' || !id(result.reviewId)) throw Error();
        resetReview();
        if (result.files !== undefined) acceptFiles(result.files, context);
        return show('review', 'rescan-requested', 'A rescan was requested. The document stays locked until the server confirms a clean scan and independent approval.');
      }, {reviewMutation: true});
    }
  });
}
