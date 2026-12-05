// Real ticket DOM/code with an explicitly synthetic in-memory save port.
// This builder reads source text only; it never imports Firebase or contacts a service.
import fs from 'node:fs';
import { createHash } from 'node:crypto';
const root = new URL('../', import.meta.url);
const files = ['projects.html', 'assets/js/utils/format.js', 'assets/js/tickets/ticket-cards.js',
  'assets/js/tickets/ticket-documents.js', 'assets/js/tickets/ticket-calculations.js', 'assets/js/forms/signatures.js'];

export function buildTicketBrowserFixture() {
  const sources = Object.fromEntries(files.map(path => [path, fs.readFileSync(new URL(path, root), 'utf8')]));
  const page = sources['projects.html'];
  const starts = [...page.matchAll(/^  (?:async )?function (\w+)\(/gm)];
  const fn = name => {
    const i = starts.findIndex(m => m[1] === name);
    if (i < 0) throw Error(`Missing page function ${name}`);
    return page.slice(starts[i].index, starts[i + 1]?.index ?? page.length);
  };
  const moduleText = path => sources[path].replace(/^import[^\n]*\n/gm, '').replace(/^export /gm, '');
  const style = /<style>([\s\S]*?)<\/style>/.exec(page)?.[1];
  const modal = id => page.split(/\r?\n/).find(line => line.startsWith(`<div class="modal-overlay" id="${id}"`));
  if (!style || !modal('modal-extra-ticket') || !modal('modal-ticket-detail')) throw Error('Ticket markup unavailable');
  const functions = ['getCurrentProjectTicketsData', 'renderProjectTicketsTab', 'getTicketDashboardData',
    'renderTicketDashboard', 'renderMainTickets', 'applyTicketPricingLock', 'ensureTicketModalCloseButton',
    'openExtraWorkTicketModal', 'fillTicketProjectInfo', 'addTicketLaborRow', 'addTicketMaterialRow',
    'addTicketEquipmentRow', 'removeTicketRow', 'collectTicketRows', 'updateTicketGrandTotal',
    'initTicketSignaturePads', 'clearTicketSignature', 'getTicketSignature', 'getCurrentTicketDraftData',
    'ticketDocumentHTML', 'printCurrentTicketDraft', 'saveExtraWorkTicket', 'openTicketDetail',
    'editSelectedTicket', 'printTicketDetail'];
  const sourceCode = [moduleText('assets/js/utils/format.js'), moduleText('assets/js/tickets/ticket-cards.js'),
    moduleText('assets/js/tickets/ticket-documents.js').replace('function ticketDocumentHTML(', 'function buildTicketDocumentHTML('),
    moduleText('assets/js/tickets/ticket-calculations.js'), moduleText('assets/js/forms/signatures.js'),
    ...functions.map(fn)].join('\n');
  if (/<\/script/i.test(sourceCode)) throw Error('Unexpected script terminator in source');
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">
<title>PAL ticket fix — local sample test</title><style>${style}
body { padding:20px; } #sample-shell { max-width:1120px;margin:auto; }
#sample-toolbar { display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin:16px 0; }
#sample-toolbar label { display:flex;gap:8px;align-items:center; }
#sample-status { padding:10px 0;min-height:40px; } .sample-note { margin:8px 0; }
@media(max-width:600px) { body { padding:12px; } }
</style></head><body><main id="sample-shell">
<h1>Ticket fix test</h1><p class="sample-note">Sample data only. Saves stay in this page; no PAL account or records are connected.</p>
<div id="sample-toolbar"><label>View <select id="sample-view"><option value="main">All tickets</option><option value="project">Project tickets</option></select></label>
<label>Sample role <select id="sample-role"><option value="office">Office</option><option value="field">Foreman</option></select></label>
<button type="button" class="btn-secondary" id="sample-new">New sample ticket</button>
<button type="button" class="btn-secondary" id="sample-reset">Reset samples</button></div>
<div id="sample-status" role="status" aria-live="polite"></div>
<div id="main-sample"><label>Search <input id="ticket-search" oninput="renderMainTickets()"></label>
<select id="ticket-project-filter" aria-label="Project filter" onchange="renderMainTickets()"><option value="all">All sample projects</option><option value="sample-project">Sample project</option></select>
<div id="tickets-list-main"></div></div><div id="project-sample" hidden><div id="project-ticket-list"></div></div>
</main>${modal('modal-extra-ticket')}${modal('modal-ticket-detail')}
<script>${sourceCode}
const sampleAttackId = "sample');window.sampleInjected=true;//";
const sampleMarkup = '<img src=x onerror="window.sampleInjected=true">';
let allProjects = [], allTickets = [], currentProject, currentProjectDoc, selectedTicket = null;
let editingTicketOriginal = null, editingTicketProjectId = null, editingTicketId = null;
const currentUser = {uid:'synthetic-user',displayName:'Sample foreman',email:'sample@example.invalid'};
const db = Object.freeze({sampleOnly:true});
window.sampleWrites = 0; window.sampleAudit = []; window.sampleInjected = false;
function requireCloudConnection() { return true; } // Synthetic port only, no network.
function isOfficeRole() { return document.getElementById('sample-role').value === 'office'; }
function toast(text) { document.getElementById('sample-status').textContent = text + ' — local sample only'; }
function closeModal(id) { document.getElementById(id).classList.remove('open'); }
function setupProjectHistoryFilter() {} function syncProjectRecordBrowserDefaultFilter() {}
function projectHistoryMatches() { return true; } function setProjectHistoryCount() {} function renderProjectRecordBrowser() {}
function normalizeWorkType(value) { return value; } function updateProjectSummary() {}
function refreshTicketProjectOptions() {
  const select=document.getElementById('ticket-project-select'); const option=document.createElement('option');
  option.value='sample-project';option.textContent='Sample project';select.replaceChildren(option);
}
function doc(_db, collection, id) {
  if (_db !== db || collection !== 'projects' || id !== 'sample-project') throw Error('Outside sample project');
  return {id};
}
async function getDoc(reference) { return {exists:()=>reference.id==='sample-project',data:()=>structuredClone(currentProjectDoc)}; }
function arrayUnion(value) { return {sampleUnion:value}; }
async function updateDoc(reference, data) {
  if (reference.id !== 'sample-project' || Object.keys(data).some(k=>k!=='extraTickets')) throw Error('Outside sample write');
  currentProjectDoc.extraTickets = data.extraTickets.sampleUnion
    ? [...currentProjectDoc.extraTickets,structuredClone(data.extraTickets.sampleUnion)] : structuredClone(data.extraTickets);
  window.sampleWrites++;
}
async function logAuditEvent(name) { window.sampleAudit.push(name); }
function loadProjects() { currentProject={id:'sample-project',...currentProjectDoc};allProjects=[currentProject]; }
function loadMainTickets() { allTickets=currentProject.extraTickets.map(t=>({...t,projectId:currentProject.id}));renderMainTickets(); }
function resetSamples() {
  closeModal('modal-ticket-detail');closeModal('modal-extra-ticket');selectedTicket=null;
  const base={projectName:'Sample project',projectJobNumber:'SAMPLE-001',date:'2026-12-04',status:'Submitted',authorizedBy:'Sample GC',
    location:'Floor 9',workType:'Fireproofing',description:'Additional fireproofing at steel connections.',
    labor:[{name:'Sample crew',trade:'Fireproofing',st:8,ot:0,dt:0,rate:25,total:200}],
    materials:[{qty:3,unit:'bags',description:'Sample material',unitCost:10,total:30}],equipment:[],
    laborTotal:200,materialTotal:30,equipmentTotal:0,bondTotal:0,taxTotal:0,otherTotal:0,grandTotal:230,
    contractorSignature:typedSignatureToImage('Sample GC'),palSignature:typedSignatureToImage('Sample Foreman')};
  currentProjectDoc={name:'Sample project',jobNumber:'SAMPLE-001',extraTickets:[
    {...structuredClone(base),id:'sample-normal',ticketNo:'SAMPLE-101'},
    {...structuredClone(base),id:sampleAttackId,ticketNo:'SAMPLE-102',description:'Harmless test: this ticket has an intentionally unusual hidden ID.'},
    {...structuredClone(base),id:'sample-markup',ticketNo:'SAMPLE-103',description:sampleMarkup,
      labor:[{name:'Sample crew',st:sampleMarkup,ot:0,dt:0,rate:'1" onfocus="window.sampleInjected=true',total:0}],
      materials:[{qty:sampleMarkup,description:'Untrusted quantity',unitCost:0,total:0}],
      contractorSignature:'x" onerror="window.sampleInjected=true',grandTotal:0}
  ]};
  window.sampleWrites=0;window.sampleInjected=false;window.sampleAudit=[];
  loadProjects();loadMainTickets();renderProjectTicketsTab();toast('Choose a sample ticket');
}
document.getElementById('sample-view').addEventListener('change', event=>{
  document.getElementById('main-sample').hidden=event.target.value!=='main';
  document.getElementById('project-sample').hidden=event.target.value!=='project';
});
document.getElementById('sample-role').addEventListener('change', applyTicketPricingLock);
document.getElementById('sample-new').addEventListener('click', ()=>openExtraWorkTicketModal('sample-project'));
document.getElementById('sample-reset').addEventListener('click', resetSamples);
for (const button of document.querySelectorAll('button[onclick]')) {
  if (/copyGcSignatureLink|openGcSignatureLinkModal|downloadTicketDetail|downloadCurrentTicketDraft/.test(button.getAttribute('onclick'))) {
    button.disabled=true;button.title='Requires the connected app; unavailable in this local sample.';
  }
}
window.sampleFixture={attackId:sampleAttackId,markup:sampleMarkup,selected:()=>selectedTicket,records:()=>currentProjectDoc.extraTickets};
resetSamples();window.sampleReady=true;
</script></body></html>`;
  return {html, sourcePins: files.map(path=>({path,sha256:createHash('sha256').update(sources[path]).digest('hex')})),functions};
}
