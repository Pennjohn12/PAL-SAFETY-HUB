// Date/current policy mirrored from functions/employee-certification-renewal.js. Offline parity test guards drift.
function fail(message) { throw new Error(message); }
function dateOnly(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;
  const time = Date.parse(`${value}T00:00:00.000Z`);
  return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value ? value : null;
}
function archived(record) {
  return !record || record.archived === true || record.deleted === true
    || String(record.status || '').toLowerCase() === 'archived';
}
function category(record) {
  // Never merge distinct credentials (including OSHA 10/30 or custom titles).
  const type = String(record.type || '').trim().toLowerCase();
  const title = String(record.title || record.name || '').trim().toLowerCase();
  return JSON.stringify([type, title]);
}
function accepted(record) {
  if (archived(record)) return false;
  // Existing Office-created records predate the renewal workflow. Do not
    // reinterpret legacy records as new self-submissions or mutate their history.
  if (record.renewalVersion !== undefined || record.submissionId !== undefined) {
    return record.renewalVersion === 1 && record.reviewStatus === 'approved'
      && record.malwareScanStatus === 'clean' && record.securityStatus === 'clean'
      && Boolean(record.approvedByUid && record.approvedAt && record.objectIdentity);
  }
  if (record.reviewStatus && record.reviewStatus !== 'approved') return false;
  if (record.malwareScanStatus && record.malwareScanStatus !== 'clean') return false;
  if (record.securityStatus && record.securityStatus !== 'clean') return false;
  return true;
}
function selectCurrentCertifications(records, asOf) {
  if (!dateOnly(asOf)) fail('A valid reporting date is required.');
  const eligible = (Array.isArray(records) ? records : []).filter(record => accepted(record)
    && (record.renewalVersion !== 1 || (dateOnly(record.issueDate) && dateOnly(record.expirationDate)
      && record.issueDate <= asOf && record.issueDate <= record.expirationDate)));
  const replacement = new Map();
  for (const record of eligible) {
    // Only explicitly reviewed renewals supersede history; a legacy upload alone
    // does not silently acquire new review semantics. Future/invalid renewals
    // cannot hide existing credentials. Once a renewal expires it remains the
    // current (now expired) representative; superseded history must not reappear.
    if (record.renewalVersion !== 1 || !dateOnly(record.expirationDate)
        || !dateOnly(record.issueDate)
        || record.issueDate > asOf || record.issueDate > record.expirationDate) continue;
    const key = category(record);
    let winner = replacement.get(key) || record;
    for (const candidate of eligible) {
      if (category(candidate) !== key || !dateOnly(candidate.expirationDate)
          || (candidate.renewalVersion === 1 && !dateOnly(candidate.issueDate))
          || (candidate.issueDate && (!dateOnly(candidate.issueDate) || candidate.issueDate > asOf || candidate.issueDate > candidate.expirationDate))) continue;
      if (candidate.expirationDate > winner.expirationDate
          || (candidate.expirationDate === winner.expirationDate && String(candidate.approvedAt || '') > String(winner.approvedAt || ''))) winner = candidate;
    }
    replacement.set(key, winner);
  }
  const emitted = new Set();
  return eligible.filter(record => {
    const key = category(record), winner = replacement.get(key);
    if (!winner) return true;
    if (!dateOnly(record.expirationDate)) return true;
    if (emitted.has(key)) return false;
    if (record !== winner) return false;
    emitted.add(key); return true;
  });
}

export { dateOnly, selectCurrentCertifications };

export function certificationCivilDay(now = new Date()) {
  const format = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/New_York', year: 'numeric', month: '2-digit', day: '2-digit' });
  const parts = Object.fromEntries(format.formatToParts(now).map(part => [part.type, part.value]));
  return parts.year + '-' + parts.month + '-' + parts.day;
}

export function certificationDaysUntil(expirationDate, now = new Date()) {
  if (!dateOnly(expirationDate)) return null;
  return (Date.parse(expirationDate + 'T00:00:00Z') - Date.parse(certificationCivilDay(now) + 'T00:00:00Z')) / 86400000;
}
