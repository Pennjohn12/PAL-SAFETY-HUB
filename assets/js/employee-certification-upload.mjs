// UI only. A reviewed protected transport must be supplied at composition time.
export function bindEmployeeCertificationUpload({ form, entry, status, getSession, transport }) {
  let generation = 0;
  let busy = false;
  const submit = form.querySelector('[type=submit]');
  const unavailable = 'Certificate uploads are not available here yet. Contact PAL Office to submit a certificate.';
  const available = () => {
    const session = getSession();
    return session?.uid && session.available === true && typeof transport === 'function' ? session : null;
  };
  function reset() {
    generation++;
    busy = false;
    form.hidden = true;
    form.reset();
    submit.disabled = true;
    entry.disabled = !available();
    status.textContent = entry.disabled ? unavailable : '';
  }
  entry.addEventListener('click', () => {
    if (!available()) return;
    form.hidden = false;
    submit.disabled = false;
    status.textContent = '';
  });
  form.querySelector('[data-cancel]').addEventListener('click', reset);
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const session = available();
    if (!session || form.hidden || busy) return;
    const file = form.elements.certificate.files[0];
    const allowed = new Map([['pdf', 'application/pdf'], ['jpg', 'image/jpeg'], ['jpeg', 'image/jpeg'], ['png', 'image/png']]);
    const type = form.elements.certType.value.trim(), title = form.elements.certTitle.value.trim();
    const issueDate = form.elements.issueDate.value, expirationDate = form.elements.expirationDate.value;
    if (!file || !type || !title || !issueDate || !expirationDate || issueDate > expirationDate
        || !file.name.includes('.') || allowed.get(file.name.split('.').pop().toLowerCase()) !== file.type
        || !Number.isSafeInteger(file.size) || file.size <= 0 || file.size >= 25 * 1024 * 1024) {
      status.textContent = 'Enter the certificate details and choose a PDF, JPG or PNG under 25 MB.';
      return;
    }
    const started = ++generation;
    const current = () => {
      const now = available();
      return now && !form.hidden && started === generation &&
        now.uid === session.uid && now.generation === session.generation;
    };
    busy = true;
    submit.disabled = true;
    status.textContent = 'Submitting certificate…';
    try {
      const receipt = await transport({ type, title, issueDate, expirationDate, file });
      if (!current()) return;
      if (receipt?.reviewStatus !== 'pending' || receipt.uploadState !== 'finalized'
          || typeof receipt.submissionId !== 'string' || !receipt.submissionId) throw new Error('Missing final receipt');
      reset();
      status.textContent = 'Certificate submitted for review. Your current certificate stays on file until PAL Office approves the update.';
    } catch {
      if (current()) status.textContent = 'Could not confirm submission. Check your pending certificates or contact PAL Office before retrying.';
    } finally {
      if (current()) { busy = false; submit.disabled = false; }
    }
  });
  reset();
  return { reset };
}
