// Source/parse-only checks; NO SDK evaluation, DOM/browser or external request.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {buildNativeBrowserFixture,claimNativeBrowserRun,NATIVE_BROWSER_SOURCE_ROOT} from '../tools/package8-native-browser-ui-source.mjs';
import {PUBLIC_SDK_ROOT} from '../tools/package8-public-sdk-source-capture.mjs';
const REPO=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..'),ENTRY='tests/security-browser/package8-recovery.browser.mjs';
const repoRead=file=>fs.readFileSync(path.join(REPO,file)),sdkRead=file=>fs.readFileSync(path.join(PUBLIC_SDK_ROOT,file));
const hash=b=>createHash('sha256').update(b).digest('hex');
let built;
function artifact(){return built??=buildNativeBrowserFixture();}
function importMap(){return JSON.parse(/<script type="importmap">([\s\S]*?)<\/script>/.exec(artifact().html)[1]).imports;}

test('closed artifact embeds exact five pinned SDK files and current client closure; gates remain disabled',()=>{
  const a=artifact(),map=importMap();assert.equal(a.manifest.status,'PREPARED_SOURCE_ONLY_BROWSER_UNRUN');
  assert.equal(a.manifest.sdkVersion,'10.12.0');assert.equal(hash(Buffer.from(a.html)),a.manifest.htmlSha256);
  assert.equal(Buffer.byteLength(a.html),a.manifest.htmlBytes);assert.equal(a.manifest.sources.length,a.manifest.sourceCount);
  assert.equal(a.manifest.sources.filter(s=>s.source.startsWith('captured-sdk/')).length,5);
  assert.ok(Object.hasOwn(map,'pal-fixture/matrix'));assert.ok(Object.hasOwn(map,'pal-fixture/inline-submit'));
  assert.match(repoRead('assets/js/linked-field-history-page.js').toString(),/PAL_LINKED_FIELD_HISTORY_MODE='disabled'/);
  assert.match(repoRead('assets/js/linked-field-inspection-submission-page.js').toString(),/PAL_LINKED_INSPECTION_SUBMISSION_MODE='disabled'/);
  for(const value of Object.values(map))assert.match(value,/^data:text\/javascript;base64,[A-Za-z0-9+/=]+$/);
});

test('SDK manifest or captured bytes drift refuse before an executable artifact is returned',()=>{
  for(const target of ['manifest.json','firebase-app.js','firebase-auth.js']){
    assert.throws(()=>buildNativeBrowserFixture({readRepo:repoRead,readSdk:file=>file===target?Buffer.concat([sdkRead(file),Buffer.from('x')]):sdkRead(file)}),/NATIVE_BROWSER_SOURCE_DENIED/);
  }
});

test('unknown external/dynamic imports, cycles and traversal refuse instead of fetching or inventing dependencies',()=>{
  for(const spec of ["import x from 'unreviewed-package';", "import x from 'https://example.invalid/x.js';",
    "import x from '../../../other.js';", "const late=import('./late.js');"]){
    assert.throws(()=>buildNativeBrowserFixture({readSdk:sdkRead,readRepo:file=>file===ENTRY?Buffer.from(spec):repoRead(file)}),/NATIVE_BROWSER_SOURCE_DENIED/);
  }
  assert.throws(()=>buildNativeBrowserFixture({readSdk:sdkRead,readRepo:file=>file==='assets/js/linked-field-history-page.js'
    ?Buffer.from("import {x} from './linked-field-history-page.js';"):repoRead(file)}),/NATIVE_BROWSER_SOURCE_DENIED/);
});

test('inline handler boundary drift refuses; derived handler retains exact current source and no active page is executed',()=>{
  for(const value of [Buffer.from('missing'),Buffer.concat([repoRead('index.html'),Buffer.from('    async function submitActiveDocumentToProject()')])]){
    assert.throws(()=>buildNativeBrowserFixture({readSdk:sdkRead,readRepo:file=>file==='index.html'?value:repoRead(file)}),/NATIVE_BROWSER_SOURCE_DENIED/);
  }
  const body=Buffer.from(importMap()['pal-fixture/inline-submit'].split(',')[1],'base64').toString();
  const html=repoRead('index.html').toString(),start=html.indexOf('    async function submitActiveDocumentToProject()'),end=html.indexOf('    function escapeHtml(',start);
  assert.ok(body.includes(html.slice(start,end)));assert.doesNotMatch(body,/initializeApp\(/);
});

test('every embedded ESM dependency resolves in import map; native Node parser stays UNLINKED with no evaluation',()=>{
  const sources=Object.fromEntries(Object.entries(importMap()).map(([key,data])=>[key,Buffer.from(data.split(',')[1],'base64').toString()]));
  const program="import fs from 'node:fs';import assert from 'node:assert/strict';import {SourceTextModule} from 'node:vm';const files=JSON.parse(fs.readFileSync(0,'utf8'));for(const [key,source]of Object.entries(files)){const module=new SourceTextModule(source,{identifier:key});assert.equal(module.status,'unlinked');for(const spec of module.dependencySpecifiers)assert.ok(Object.hasOwn(files,spec));}console.log('NATIVE_SOURCE_MODULE_PARSE_ONLY_PASS|NO_LINK_OR_EVALUATION');";
  const out=execFileSync(process.execPath,['--experimental-vm-modules','--no-warnings','--input-type=module','-e',program],
    {input:JSON.stringify(sources),timeout:10000,stdio:['pipe','pipe','pipe']});
  assert.equal(String(out).trim(),'NATIVE_SOURCE_MODULE_PARSE_ONLY_PASS|NO_LINK_OR_EVALUATION');
});

test('CSP authorizes only exact inline guards/import map/entry and data modules, denying page connections or remote scripts',()=>{
  const html=artifact().html,csp=/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html)[1];
  assert.match(csp,/default-src 'none'/);assert.match(csp,/connect-src 'none'/);assert.match(csp,/base-uri 'none'/);assert.match(csp,/form-action 'none'/);
  assert.doesNotMatch(csp,/https:|'unsafe-inline'|'unsafe-eval'/);
  const scripts=[...html.matchAll(/<script(?: type="[^"]+")?>([\s\S]*?)<\/script>/g)];assert.equal(scripts.length,3);
  for(const script of scripts){const pin=createHash('sha256').update(script[1]).digest('base64');assert.ok(csp.includes("'sha256-"+pin+"'"));}
  assert.match(scripts[0][1],/networkAttempts/);assert.match(scripts[0][1],/30000/);
  assert.doesNotMatch(html,/<script src=|<iframe|<form\s/);
});

test('one-run claim validates artifact/current source before exclusive marker; failure or changed bytes never rearm',()=>{
  const a=artifact(),manifest=Buffer.from(JSON.stringify(a.manifest)),pin=hash(manifest),writes=new Map();
  const ports={read:name=>name==='manifest.json'?manifest:Buffer.from(a.html),build:()=>a,
    write:(name,body)=>{assert.equal(writes.has(name),false);writes.set(name,body);}};
  assert.match(claimNativeBrowserRun(pin,ports).url,/fixture\.html$/);assert.equal(writes.get('BROWSER_STARTED'),'ONE_BROWSER_ATTEMPT_NO_RETRY\n');
  assert.throws(()=>claimNativeBrowserRun(pin,ports));
  for(const override of [{read:()=>Buffer.from('changed')},{build:()=>({html:'changed'})}]){
    assert.throws(()=>claimNativeBrowserRun(pin,{...ports,...override,write:()=>assert.fail('must not claim')}));
  }
});

test('actual unapproved preparation CLI preserves absent or existing artifact, no browser launch or SDK evaluation surface',()=>{
  const existed=fs.existsSync(NATIVE_BROWSER_SOURCE_ROOT);let failure;
  try{execFileSync(process.execPath,['tools/package8-native-browser-ui-source.mjs','--not-approved'],{timeout:5000,stdio:['pipe','pipe','pipe']});assert.fail('must refuse');}
  catch(error){failure=error;}
  assert.equal(failure.status,1);assert.equal(String(failure.stdout).trim(),'P8_NATIVE_BROWSER_SOURCE_PREPARATION_FAIL|NO_RETRY');
  assert.equal(String(failure.stderr),'');assert.equal(fs.existsSync(NATIVE_BROWSER_SOURCE_ROOT),existed);
  const source=repoRead('tools/package8-native-browser-ui-source.mjs').toString();
  assert.doesNotMatch(source,/\b(?:eval|spawn|execFile|unlinkSync|rmSync)\s*\(|await import\(|https\.get\(/);
});

test('changed owner-bound page intentionally invalidates old browser fixture without rewriting or rearming consumed artifacts',()=>{
  const saved=fs.readFileSync(path.join(NATIVE_BROWSER_SOURCE_ROOT,'fixture.html'));
  assert.notEqual(hash(Buffer.from(buildNativeBrowserFixture().html)),hash(saved));
  const marker=fs.readFileSync(path.join(NATIVE_BROWSER_SOURCE_ROOT,'BROWSER_STARTED'),'utf8');
  assert.equal(marker,'ONE_BROWSER_ATTEMPT_NO_RETRY\n');
  assert.throws(()=>claimNativeBrowserRun('18f9397083bb3f0dd77fb4cde67021d175a541a300b78e9f750058416a6f2874',
    {write:()=>assert.fail('source drift must refuse before any claim write')}));
  assert.equal(fs.readFileSync(path.join(NATIVE_BROWSER_SOURCE_ROOT,'BROWSER_STARTED'),'utf8'),marker);
  assert.equal(hash(saved),'edb802e29b30b6b041474cb404bc65156fda13a4168aaa76b6478e2a388fb67f');
});

test('prepared native artifact receipt pins saved HTML and manifest without opening it or claiming a run',()=>{
  const manifest=fs.readFileSync(path.join(NATIVE_BROWSER_SOURCE_ROOT,'manifest.json'));
  assert.equal(hash(manifest),'18f9397083bb3f0dd77fb4cde67021d175a541a300b78e9f750058416a6f2874');
  const m=JSON.parse(manifest),html=fs.readFileSync(path.join(NATIVE_BROWSER_SOURCE_ROOT,'fixture.html'));
  assert.equal(m.status,'PREPARED_SOURCE_ONLY_BROWSER_UNRUN');assert.equal(m.sourceCount,32);
  assert.equal(html.length,1172389);assert.equal(hash(html),'edb802e29b30b6b041474cb404bc65156fda13a4168aaa76b6478e2a388fb67f');
  assert.equal(m.htmlSha256,hash(html));
  const marker=path.join(NATIVE_BROWSER_SOURCE_ROOT,'BROWSER_STARTED'),expected=['fixture.html','manifest.json'];
  if(fs.existsSync(marker)){expected.push('BROWSER_STARTED');assert.equal(fs.readFileSync(marker,'utf8'),'ONE_BROWSER_ATTEMPT_NO_RETRY\n');}
  assert.deepEqual(fs.readdirSync(NATIVE_BROWSER_SOURCE_ROOT).sort(),expected.sort());
});
