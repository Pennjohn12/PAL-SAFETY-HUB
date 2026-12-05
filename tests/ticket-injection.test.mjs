// Owned source + built-ins only. Synthetic DOM/events, not a browser, SDK or cloud test.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { renderTicketCards, isTicketReference } from '../assets/js/tickets/ticket-cards.js';
import { ticketPaperHTML, ticketDocumentHTML } from '../assets/js/tickets/ticket-documents.js';
import { esc, money } from '../assets/js/utils/format.js';
import { publicTicketSignedView, getTicketSignatureLink } from '../assets/js/security/public-links.js';
import { ticketLaborRowHTML, ticketMaterialRowHTML, ticketEquipmentRowHTML, collectTicketRowsFromDocument, calculateTicketTotals } from '../assets/js/tickets/ticket-calculations.js';

const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
const cardSource = fs.readFileSync(new URL('../assets/js/tickets/ticket-cards.js', import.meta.url), 'utf8');
const png = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a8uoAAAAASUVORK5CYII=';
const payloads = [
  "x');globalThis.ticketInjected=true;//", 'x\");globalThis.ticketInjected=true;//',
  '"><img src=x onerror="globalThis.ticketInjected=true">',
  '&#39;);globalThis.ticketInjected=true;//', '</script><svg onload=globalThis.ticketInjected=true>',
  'legacy ID with spaces / quotes \' " & Unicode é',
];
const ticket = (more = {}) => ({ id: 't_123_abc', projectId: 'project-1', ticketNo: 'T-123',
  projectName: 'Synthetic Project', projectJobNumber: 'PAL-001', date: '2026-12-04',
  status: 'Submitted', authorizedBy: 'GC reviewer', description: 'Extra work', grandTotal: 1234.5, ...more });

function dom() {
  class Node {
    constructor(tag) {
      this.tag = tag; this.children = []; this.attributes = {}; this.listeners = {};
      this.style = {}; this.ownerDocument = document; this._text = ''; this.className = '';
      this.classList = { add: name => { this.className += ` ${name}`; } };
    }
    set textContent(value) { this._text = String(value); this.children = []; }
    get textContent() { return this._text + this.children.map(c => c.textContent).join(''); }
    set innerHTML(value) { assert.fail(`Unexpected HTML sink on ${this.tag}`); }
    setAttribute(name, value) { assert.ok(!/^on/i.test(name)); this.attributes[name] = String(value); }
    append(...nodes) { this.children.push(...nodes.flatMap(n => n.tag === '#fragment' ? n.children : [n])); }
    replaceChildren(...nodes) { this.children = []; this._text = ''; this.append(...nodes); }
    addEventListener(name, callback) { (this.listeners[name] ??= []).push(callback); }
    click() { for (const cb of this.listeners.click || []) cb(); }
    key(key, repeat = false) {
      const event = { key, repeat, prevented: false, preventDefault() { this.prevented = true; } };
      for (const cb of this.listeners.keydown || []) cb(event);
      return event;
    }
  }
  const document = { createElement: tag => new Node(tag), createDocumentFragment: () => new Node('#fragment') };
  const root = new Node('section');
  return { document, root, all: (n = root) => [n, ...n.children.flatMap(c => walk(c))] };
  function walk(n) { return [n, ...n.children.flatMap(c => walk(c))]; }
}

function extract(name, next) {
  const start = page.indexOf(`  function ${name}(`);
  const end = page.indexOf(`  function ${next}(`, start);
  assert.ok(start >= 0 && end > start, name);
  return page.slice(start, end);
}

function appFixture({ tickets = [ticket()], projectId = 'project-1', projects } = {}) {
  const f = dom(), byId = new Map();
  for (const id of ['project-ticket-list', 'tickets-list-main', 'ticket-detail-grid', 'modal-ticket-detail']) {
    const node = f.document.createElement('div');
    // The existing detail renderer and static empty states intentionally use HTML.
    Object.defineProperty(node, 'innerHTML', { get() { return this.html || ''; },
      set(value) { this.html = value; this.children = []; } });
    byId.set(id, node);
  }
  byId.set('ticket-search', { value: '' }); byId.set('ticket-project-filter', { value: 'all' });
  f.document.getElementById = id => byId.get(id) || null;
  const alerts = [], edited = [], printed = [], downloaded = [];
  const ctx = vm.createContext({ document: f.document, renderTicketCards, isTicketReference, ticketPaperHTML,
    ticketDocumentHTML, esc, money, allTickets: tickets, currentProject: { id: projectId },
    allProjects: projects || [{ id: projectId, name: 'Synthetic Project', jobNumber: 'PAL-001', extraTickets: tickets }],
    selectedTicket: null, getCurrentProjectTicketsData: () => ({ tickets, totals: {} }),
    renderTicketDashboard() {}, toast: text => alerts.push(text), closeModal() {},
    openExtraWorkTicketModal: (...args) => edited.push(args),
    window: { open: () => ({ document: { write: html => printed.push(html), close() {} } }) },
    ticketFileName: () => 'synthetic-ticket.html', downloadHtmlDocument: (...args) => downloaded.push(args),
  });
  vm.runInContext([
    extract('renderProjectTicketsTab', 'getTicketDashboardData'),
    extract('renderMainTickets', 'applyTicketPricingLock'),
    extract('openTicketDetail', 'editSelectedTicket'),
    extract('editSelectedTicket', 'printTicketDetail'),
    extract('printTicketDetail', 'downloadTicketDetail'),
    page.slice(page.indexOf('  function downloadTicketDetail('), page.indexOf('  async function syncSignedTicketRequestsForProject(')),
  ].join('\n'), ctx);
  return { ...f, byId, ctx, alerts, edited, printed, downloaded };
}

test('both card layouts keep malicious IDs and labels as data with no HTML or handler-source sink', () => {
  for (const projectView of [false, true]) for (const value of payloads) {
    const f = dom(), calls = [];
    const record = ticket({ id: value, projectId: value, ticketNo: value, date: value,
      status: value, authorizedBy: value, description: value, projectName: value, projectJobNumber: value });
    renderTicketCards(f.root, [record], { projectId: value, projectView, onOpen: (...args) => calls.push(args) });
    assert.ok(f.root.textContent.includes(value));
    assert.ok(f.all().every(n => !['script', 'img', 'svg'].includes(n.tag)));
    assert.ok(f.all().every(n => !Object.keys(n.attributes).some(a => /^on/i.test(a))));
    f.root.children[0].click();
    assert.deepEqual(calls, [[value, value]]);
  }
  assert.doesNotMatch(cardSource, /innerHTML|insertAdjacentHTML|\beval\s*\(|new Function|\.dataset|\.onclick/);
});

test('click, Enter and Space open each layout exactly once; other/repeated keys do not', () => {
  for (const projectView of [false, true]) {
    const f = dom(), calls = [];
    renderTicketCards(f.root, [ticket()], { projectId: 'project-1', projectView, onOpen: (...args) => calls.push(args) });
    const card = f.root.children[0];
    assert.equal(card.tabIndex, 0); assert.equal(card.attributes.role, 'button');
    card.click();
    assert.equal(card.key('Enter').prevented, true); assert.equal(card.key(' ').prevented, true);
    assert.equal(card.key('Escape').prevented, false); card.key('Enter', true); card.key(' ', true);
    assert.deepEqual(calls, Array.from({ length: 3 }, () => ['project-1', 't_123_abc']));
  }
});

test('event binding preserves exact legacy string IDs and captures values before record mutation', () => {
  const f = dom(), calls = [], record = ticket({ id: payloads[5] });
  renderTicketCards(f.root, [record], { onOpen: (...args) => calls.push(args) });
  record.id = 'changed'; record.projectId = 'changed-project';
  f.root.children[0].click();
  assert.deepEqual(calls, [['project-1', payloads[5]]]);
});

test('missing or non-string references cannot activate a card or coerce to another ticket', () => {
  for (const invalid of ['', undefined, null, 123, {}, ['t_123_abc']]) {
    for (const field of ['id', 'projectId']) {
      const f = dom();
      renderTicketCards(f.root, [ticket({ [field]: invalid })], { onOpen() { assert.fail('Invalid reference opened'); } });
      const card = f.root.children[0]; card.click(); card.key('Enter');
      assert.equal(card.attributes['aria-disabled'], 'true'); assert.notEqual(card.tabIndex, 0);
    }
  }
});

test('card labels, totals, layout classes and long description preview are preserved as text', () => {
  const f = dom(), description = '<>&\"\''.repeat(50);
  renderTicketCards(f.root, [ticket({ description })], { onOpen() {} });
  assert.equal(f.root.children[0].className, 'ticket-card');
  assert.ok(f.root.textContent.includes('$1,234.50'));
  assert.equal(f.all().find(n => n.tag === 'p').textContent, description.slice(0, 180) + '...');
  renderTicketCards(f.root, [ticket()], { projectView: true, projectId: 'project-1', onOpen() {} });
  assert.equal(f.root.children.length, 1);
  assert.equal(f.root.children[0].className, 'ticket-card project-record-tab');
  assert.ok(f.all().some(n => n.className === 'ticket-card-head'));
});

test('actual project renderer sorts tickets and binds exact project/ticket identity without executing payloads', () => {
  const id = payloads[0], projectId = payloads[2];
  const f = appFixture({ projectId, tickets: [ticket({ id: 'older', date: '2026-12-01' }), ticket({ id, date: '2026-12-04' })] });
  f.ctx.renderProjectTicketsTab();
  const cards = f.byId.get('project-ticket-list').children;
  assert.equal(cards.length, 2);
  f.ctx.currentProject.id = 'other-project';
  cards[0].click();
  assert.equal(f.ctx.selectedTicket.id, id); assert.equal(f.ctx.selectedTicket.projectId, projectId);
  assert.equal(f.ctx.ticketInjected, undefined);
  assert.match(f.byId.get('modal-ticket-detail').className, /open/);
  cards[1].key('Enter'); assert.equal(f.ctx.selectedTicket.id, 'older');
});

test('actual main renderer keeps search/project filtering and opens malicious IDs as data', () => {
  const f = appFixture({ tickets: [ticket({ id: payloads[0] }), ticket({ id: 'other', projectId: 'project-2', description: 'Other task' })] });
  f.byId.get('ticket-project-filter').value = 'project-1';
  f.byId.get('ticket-search').value = 'EXTRA work';
  f.ctx.renderMainTickets();
  const list = f.byId.get('tickets-list-main'); assert.equal(list.children.length, 1);
  list.children[0].click(); assert.equal(f.ctx.selectedTicket.id, payloads[0]);
  assert.equal(f.ctx.ticketInjected, undefined);
  f.byId.get('ticket-search').value = 'no-match'; f.ctx.renderMainTickets();
  assert.equal(list.children.length, 0); assert.match(list.innerHTML, /No extra work tickets found/);
});

test('actual project renderer retains its empty state without stale ticket cards', () => {
  const tickets = [ticket()], f = appFixture({ tickets });
  f.ctx.renderProjectTicketsTab(); tickets.length = 0; f.ctx.renderProjectTicketsTab();
  assert.equal(f.byId.get('project-ticket-list').children.length, 0);
  assert.match(f.byId.get('project-ticket-list').innerHTML, /No extra work tickets yet/);
});

test('direct detail entry refuses malformed or unknown references without selecting another ticket', () => {
  const f = appFixture();
  for (const args of [[{}, 't_123_abc'], ['project-1', null], ['missing', 't_123_abc'], ['project-1', 'missing']]) {
    f.ctx.openTicketDetail(...args); assert.equal(f.ctx.selectedTicket, null);
  }
  assert.equal(f.alerts.length, 4);
});

test('ticket paper escapes hours and quantities even when saved records bypass ordinary input controls', () => {
  for (const payload of payloads) {
    const html = ticketPaperHTML(ticket({ labor: [{ st: payload, ot: payload, dt: payload }],
      materials: [{ qty: payload }], equipment: [{ qty: payload }] }));
    assert.equal(html.split(`<td>${esc(payload)}</td>`).length - 1, 5);
    assert.doesNotMatch(html, /<script\b|<svg\b|<img\b|<[^>]+\sonerror=/);
  }
});

test('ticket paper and exports reject injected attributes, remote URLs and unsupported signature formats', () => {
  for (const value of ['x\" onerror=\"globalThis.ticketInjected=true', 'https://example.invalid/track.png',
    'javascript:globalThis.ticketInjected=true', 'data:image/svg+xml,<svg onload=alert(1)>',
    'data:image/png;base64,', 'data:image/png;base64,AAAA\n', 'data:image/png;base64,AAA', {}]) {
    const record = ticket({ contractorSignature: value, palSignature: value });
    for (const html of [ticketPaperHTML(record), ticketDocumentHTML(record, '', false)]) {
      assert.doesNotMatch(html, /<img\b|onerror=|<svg|javascript:/);
      assert.equal(html.split('Signature image unavailable').length - 1, 2);
    }
    assert.equal(record.contractorSignature, value);
  }
});

test('drawn/typed PNG signature images, ticket rows and pricing survive preview and print/export', () => {
  const record = ticket({ contractorSignature: png, palSignature: png,
    labor: [{ name: 'Worker', trade: 'Fireproofing', st: 8, ot: 2, dt: 1, rate: 25, total: 275 }],
    materials: [{ qty: 3, unit: 'bags', description: 'Material', unitCost: 10, total: 30 }],
    equipment: [{ qty: 2, description: 'Lift', rate: 100, total: 200 }] });
  for (const html of [ticketPaperHTML(record), ticketDocumentHTML(record, '', true), ticketDocumentHTML(record, '', false)]) {
    assert.equal(html.split(`<img src="${png}"`).length - 1, 2);
    assert.match(html, /<td>8<\/td>/); assert.match(html, /<td>3<\/td>/); assert.match(html, /\$1,234.50/);
    assert.ok(!html.includes('Signature image unavailable'));
  }
  const producer = fs.readFileSync(new URL('../assets/js/forms/signatures.js', import.meta.url), 'utf8');
  assert.equal((producer.match(/toDataURL\("image\/png"\)/g) || []).length, 2);
});

test('existing edit, print and download actions receive the selected ticket unchanged', () => {
  const f = appFixture({ tickets: [ticket({ contractorSignature: png, palSignature: png })] });
  f.ctx.renderMainTickets(); f.byId.get('tickets-list-main').children[0].click();
  f.ctx.editSelectedTicket(); f.ctx.printTicketDetail(); f.ctx.downloadTicketDetail();
  assert.equal(f.edited[0][0], 'project-1'); assert.equal(f.edited[0][1], f.ctx.selectedTicket);
  assert.match(f.printed[0], /Daily Extra Work Order/); assert.ok(f.printed[0].includes(png));
  assert.ok(f.downloaded[0][1].includes(png));
});

test('existing GC signed-view composition preserves signature and exact URL-encoded ticket ID', t => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'window');
  Object.defineProperty(globalThis, 'window', { configurable: true, value: { location: new URL('https://example.invalid/projects.html') } });
  t.after(() => { if (previous) Object.defineProperty(globalThis, 'window', previous); else delete globalThis.window; });
  const original = ticket({ id: payloads[5] });
  const signed = publicTicketSignedView({ status: 'Signed', contractorSignature: png,
    contractorSignedBy: 'GC reviewer', contractorSignedAt: '2026-12-04T12:00:00Z' }, original);
  assert.equal(signed.id, original.id); assert.ok(ticketPaperHTML(signed).includes(png));
  const link = new URL(getTicketSignatureLink('https://example.invalid/projects.html', 'project-1', original.id, 'synthetic-token'));
  assert.ok([...link.searchParams.values()].includes(original.id));
});

test('all ticket editor number fields encode untrusted saved values inside quoted attributes', () => {
  for (const payload of payloads) {
    for (const [render, fields] of [[ticketLaborRowHTML, ['st', 'ot', 'dt', 'rate']],
      [ticketMaterialRowHTML, ['qty', 'unitCost']], [ticketEquipmentRowHTML, ['qty', 'rate']]]) {
      const html = render(Object.fromEntries(fields.map(name => [name, payload])));
      assert.equal(html.split(`value="${esc(payload)}"`).length - 1, fields.length);
      assert.doesNotMatch(html, /<script\b|<svg\b|<img\b/);
      // Each input still has exactly one value attribute; injected quotes are encoded.
      for (const input of html.matchAll(/<input\b[^>]*>/g)) {
        assert.equal((input[0].match(/\bvalue="[^"]*"/g) || []).length, 1);
      }
    }
  }
});

test('ordinary row collection and office totals keep the existing labor/material/equipment calculations', () => {
  const tr = values => ({ querySelector: selector => ({ value: String(values[selector] ?? '') }) });
  const rowsBySelector = {
    '#ticket-labor-rows tr': [tr({ '.tl-name': 'Worker', '.tl-trade': 'Fireproofing', '.tl-st': 8, '.tl-ot': 2, '.tl-dt': 1, '.tl-rate': 20 })],
    '#ticket-material-rows tr': [tr({ '.tm-qty': 3, '.tm-unit': 'bags', '.tm-desc': 'Material', '.tm-cost': 10 })],
    '#ticket-equipment-rows tr': [tr({ '.te-qty': 2, '.te-desc': 'Lift', '.te-rate': 100 })],
  };
  const rows = collectTicketRowsFromDocument({ querySelectorAll: selector => rowsBySelector[selector] });
  assert.equal(rows.labor[0].total, 260); assert.equal(rows.materials[0].total, 30); assert.equal(rows.equipment[0].total, 200);
  assert.equal(calculateTicketTotals(rows, { bondTotal: 10, taxTotal: 20, otherTotal: 30 }).grandTotal, 550);
});

test('actual pricing-mode controls still lock field-user pricing and enable office pricing', () => {
  for (const office of [false, true]) {
    const nodes = [], note = {};
    const context = vm.createContext({ isOfficeRole: () => office, document: {
      getElementById: () => note,
      querySelectorAll: selector => {
        const node = { selector, closest: () => ({ classList: { toggle: (name, value) => { node.locked = value; } } }) };
        nodes.push(node); return [node];
      },
    } });
    vm.runInContext(extract('applyTicketPricingLock', 'openProjectTicketModal'), context);
    context.applyTicketPricingLock();
    assert.equal(nodes.length, 9);
    assert.ok(nodes.every(n => n.disabled === !office && n.readOnly === !office && n.locked === !office));
    assert.match(note.textContent, office ? /Office pricing mode/ : /Field mode/);
  }
});

test('page imports the safe renderer and has no inline openTicketDetail handlers left', () => {
  assert.match(page, /import \{ isTicketReference, renderTicketCards \} from "\.\/assets\/js\/tickets\/ticket-cards\.js"/);
  assert.doesNotMatch(page, /on(?:click|keydown)=[^\n]*openTicketDetail/);
  assert.equal((page.match(/renderTicketCards\(/g) || []).length, 2);
});
