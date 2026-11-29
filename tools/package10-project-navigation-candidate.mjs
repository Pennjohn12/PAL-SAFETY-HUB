import {createHash} from 'node:crypto';

// Source-only candidate for the existing saved page. Does not write an active
// page, import an SDK or register a listener. Applying it to the protected page
// is a separate version/integration boundary; R09's current bytes stay intact.
const expectedBytes=1008671;
const expectedSha256='d9e655421dc1abd78ebd7ec8c64f339c37ceb7c568a91d0cf098bbb18e7c426e';
const fail=()=>{throw Error('PROJECT_NAVIGATION_CANDIDATE_SOURCE_MISMATCH');};
const hash=value=>createHash('sha256').update(value).digest('hex');

export function prepareProjectNavigationCandidate(source){
  if(typeof source!=='string'||Buffer.byteLength(source)!==expectedBytes||hash(source)!==expectedSha256)return fail();
  const newline=source.includes('\r\n')?'\r\n':'\n';let candidate=source.replaceAll('\r\n','\n');
  function replace(start,end,replacement){
    const a=candidate.indexOf(start),b=candidate.indexOf(end,a+start.length);
    if(a<0||b<0||candidate.indexOf(start,a+start.length)!==-1)return fail();
    const next=typeof replacement==='function'?replacement(candidate.slice(a,b)):replacement;
    if(typeof next!=='string'||next===candidate.slice(a,b))return fail();
    candidate=candidate.slice(0,a)+next+candidate.slice(b);
  }
  replace('  async function openProject(id, data) {','  async function saveProjectNotes() {',`  let projectDetailNavigationGeneration = 0;
  const projectDetailLoadGenerations = {docs:0,photos:0,reports:0};
  function captureProjectDetailContext(projectId) {
    const uid = currentUser?.uid, authGeneration = employeeCenterAuthGeneration;
    const navigationGeneration = projectDetailNavigationGeneration;
    return () => !!uid && currentUser?.uid === uid && auth.currentUser?.uid === uid
      && employeeCenterAuthGeneration === authGeneration
      && projectDetailNavigationGeneration === navigationGeneration && currentProject?.id === projectId;
  }
  function captureProjectDetailLoadContext(projectId, kind) {
    const current = captureProjectDetailContext(projectId), generation = ++projectDetailLoadGenerations[kind];
    return () => generation === projectDetailLoadGenerations[kind] && current();
  }

  async function openProject(id, data) {
    ++projectDetailNavigationGeneration;
    const previous = unsubProjectDetail; unsubProjectDetail = null;
    if (previous) previous();
    closeProtectedPayrollReview();
    linkedFieldHistoryPage?.selectProject(null);
    ordinaryFieldHistory?.reset();
    if (!currentUser?.uid || auth.currentUser?.uid !== currentUser.uid || !canUserAccessProject(data)) {
      requestedProjectId = null;
      toast('You do not have access to that project.');
      backToProjects();
      return false;
    }
    currentProject = { ...data, id };
    const current = captureProjectDetailContext(id);
    linkedFieldHistoryPage?.selectProject(id);
    ordinaryFieldHistory?.select({scope:'project',projectId:id,collection:'fieldForms'});
    currentProjectFieldForms = [];
    currentProjectDocs = [];
    currentProjectPhotos = [];
    currentProjectReports = [];
    activeProjectFieldFormFilter = 'all';
    activeProjectDashboardSection = 'safety';
    activeProjectDashboardPreviewMode = 'week';
    activeFieldFormsBrowserMonth = '';
    Object.keys(activeProjectRecordBrowserMonths).forEach(key => delete activeProjectRecordBrowserMonths[key]);
    updateProjectFieldFormSummary([]);
    const url = new URL(window.location.href);
    url.searchParams.set('projectId', id);
    history.replaceState({}, '', url.toString());
    localStorage.setItem('pal-current-project', JSON.stringify({
      id,
      name: data.name || '',
      jobNumber: data.jobNumber || '',
      location: data.location || '',
      status: data.status || 'active'
    }));
    document.getElementById('detail-project-name').textContent = data.name;
    document.getElementById('detail-project-meta').innerHTML = \`
      \${data.jobNumber ? \`<span>Job \${esc(data.jobNumber)}</span>\` : ''}
      \${data.location ? \`<span>\${esc(data.location)}</span>\` : ''}
      <span>Status: \${capitalize(data.status || 'active')}</span>
    \`;
    document.getElementById('detail-info-name').textContent = data.name || '-';
    document.getElementById('detail-info-job').textContent = data.jobNumber || '-';
    document.getElementById('detail-info-location').textContent = data.location || '-';
    document.getElementById('detail-info-status').textContent = capitalize(data.status || 'active');
    document.getElementById('detail-info-created-by').textContent = data.createdByName || '-';
    const notesEl = document.getElementById('detail-project-notes');
    if (notesEl) notesEl.value = data.notes || '';
    showView('view-detail');
    closeProjectSectionWindow(false);
    try {
      if (!current() || !await refreshProjectDetail(id,current) || !current()) return false;
      const stop = onSnapshot(doc(db, 'projects', id), async snap => {
        if (!current()) return;
        if (!snap.exists()) { backToProjects(); return; }
        const project = snap.data();
        if (!current()) return;
        if (!canUserAccessProject(project)) {
          toast('Project access changed. Returning to Projects.');
          backToProjects();
          return;
        }
        currentProjectDoc = project;
        currentProject = { ...project, id };
        const notesEl = document.getElementById('detail-project-notes');
        if (notesEl && document.activeElement !== notesEl) notesEl.value = currentProject.notes || '';
        updateProjectSummary(project);
        loadProjectDocs(id);
        loadProjectPhotos(id);
        loadProjectReports(id);
        loadProjectFieldForms(id);
        loadProjectForemen(project);
        if (isOfficeRole()) await loadEmployees();
        if (!current()) return;
        syncSignedTicketRequestsForProject(id, project).catch(() => {});
        if (document.getElementById('tab-project-tickets')?.classList.contains('active')) renderProjectTicketsTab();
        if (document.getElementById('tab-project-warehouse')?.classList.contains('active')) renderProjectWarehouseTab();
      }, () => { if (current()) { toast('Project details are unavailable.'); backToProjects(); } });
      // Registration can synchronously deliver a snapshot or retire the view.
      if (!current()) { stop(); return false; }
      unsubProjectDetail = stop;
      return true;
    } catch {
      if (current()) { toast('Project details are unavailable.'); backToProjects(); }
      return false;
    }
  }

`);
  replace('  function backToProjects() {','  async function refreshProjectDetail(projectId) {',`  function backToProjects() {
    ++projectDetailNavigationGeneration;
    currentProject = null;
    currentProjectDoc = null;
    const previous = unsubProjectDetail; unsubProjectDetail = null;
    if (previous) previous();
    closeProtectedPayrollReview();
    linkedFieldHistoryPage?.selectProject(null);
    ordinaryFieldHistory?.reset();
    const url = new URL(window.location.href);
    url.searchParams.delete('projectId');
    history.replaceState({}, '', url.toString());
    showView('view-projects');
  }

`);
  replace('  async function refreshProjectDetail(projectId) {','  function updateProjectSummary(data) {',`  async function refreshProjectDetail(projectId, current = captureProjectDetailContext(projectId)) {
    if (!current()) return false;
    const snap = await getDoc(doc(db, 'projects', projectId));
    if (!current()) return false;
    if (!snap.exists()) { backToProjects(); return false; }
    const project = snap.data();
    if (!current()) return false;
    if (!canUserAccessProject(project)) {
      toast('You do not have access to that project.');
      backToProjects();
      return false;
    }
    currentProjectDoc = project;
    updateProjectSummary(project);
    loadProjectDocs(projectId);
    loadProjectPhotos(projectId);
    loadProjectReports(projectId);
    loadProjectFieldForms(projectId);
    loadProjectForemen(project);
    if (isOfficeRole()) await loadEmployees();
    if (!current()) return false;
    syncSignedTicketRequestsForProject(projectId, project).catch(() => {});
    return true;
  }

`);
  for(const [name,kind,property,renderer,listId] of [
    ['loadProjectDocs','docs','documents','renderProjectDocsList','docs-list'],
    ['loadProjectPhotos','photos','photos','renderProjectPhotosList','photos-grid']]){
    const cache=kind==='docs'?'currentProjectDocs':'currentProjectPhotos';
    replace('  async function '+name+'(projectId) {','  function '+renderer+'() {',`  async function ${name}(projectId) {
    const current = captureProjectDetailLoadContext(projectId,'${kind}');
    if (!current()) return;
    try {
      const snap = await getDoc(doc(db, 'projects', projectId));
      if (!current()) return;
      const data = snap.exists() ? snap.data() : null;
      const rows = Array.isArray(data?.${property}) ? data.${property} : [];
      if (!current()) return;
      ${cache} = rows;
      ${renderer}();
    } catch {
      if (!current()) return;
      ${cache} = [];
      const list = document.getElementById('${listId}');
      if (list) list.textContent = 'Could not load project ${kind==='docs'?'documents':'photos'}.';
${kind==='photos'?`      const sections = document.getElementById('photos-sections');
      if (sections) sections.textContent = '';
      const message = document.getElementById('no-photos-msg');
      if (message) message.textContent = '';
`:''}    }
  }

`);
  }
  replace('  async function loadProjectReports(projectId) {','  function renderProjectReportsList() {',`  async function loadProjectReports(projectId) {
    const current = captureProjectDetailLoadContext(projectId,'reports');
    const list = document.getElementById('reports-list');
    if (!current()) return;
    try {
      const q = query(collection(db, 'projects', projectId, 'reports'), orderBy('submittedAt', 'desc'));
      const snap = await getDocs(q);
      if (!current()) return;
      const rows = [];
      snap.forEach(docSnap => rows.push({ ...docSnap.data(), id: docSnap.id }));
      if (!current()) return;
      currentProjectReports = rows;
      document.getElementById('summary-reports').textContent = rows.length;
      renderDailyReportDashboard(rows);
      if (!current()) return;
      const projectRef = doc(db, 'projects', projectId);
      if ((currentProjectDoc?.reportCount || 0) !== rows.length) {
        // Preserve the existing count update, but never dispatch it from an
        // obsolete account/navigation/request. No retry or write added here.
        updateDoc(projectRef, { reportCount: rows.length }).catch(() => {});
      }
      if (current()) renderProjectReportsList();
    } catch {
      if (!current()) return;
      currentProjectReports = [];
      if (list) { list.dataset.reportMap = '[]'; list.textContent = 'Could not load project reports.'; }
      document.getElementById('summary-reports').textContent = '';
      renderDailyReportDashboard([]);
    }
  }

`);
  replace('  async function loadProjectFieldForms(projectId = currentProject?.id) {','  function prettyFieldLabel(key) {',section=>section
    .replace("    const list = document.getElementById('field-forms-list');", "    const projectContext = captureProjectDetailContext(projectId);\n    const list = document.getElementById('field-forms-list');")
    .replace('    const current = () => !!uid', '    const current = () => projectContext() && !!uid'));
  candidate=candidate.replaceAll('\n',newline);
  return Object.freeze({source:candidate,manifest:Object.freeze({kind:'project-navigation-source-candidate-v1',
    inputBytes:expectedBytes,inputSha256:expectedSha256,outputBytes:Buffer.byteLength(candidate),outputSha256:hash(candidate),
    integrated:false,nativeExecution:false,scope:Object.freeze(['openProject','backToProjects','refreshProjectDetail',
      'loadProjectDocs','loadProjectPhotos','loadProjectReports','loadProjectFieldForms']),
    limitations:Object.freeze(['Child loader corrections are injected/source-only, not native-qualified','No current membership/rules acceptance',
      'Protected projects.html unchanged','Integration requires resolving the R09 version boundary'])})});
}
