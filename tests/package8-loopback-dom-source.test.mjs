// Source/parse and pure serving-state models only; never listen/open/evaluate SDKs.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {buildLoopbackDomSource,createLoopbackServingModel,LOOPBACK_DOM_ADDRESS} from '../tools/package8-loopback-dom-source.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex'),readRepo=p=>fs.readFileSync(new URL('../'+p,import.meta.url));
let artifact;const built=()=>artifact??=buildLoopbackDomSource();
const map=()=>JSON.parse(/<script type="importmap">([\s\S]*?)<\/script>/.exec(built().html)[1]).imports;
const request=()=>({method:'GET',path:LOOPBACK_DOM_ADDRESS.path,host:'127.0.0.1:41937',range:'',cookie:'',authorization:'',origin:'',bodyBytes:Buffer.alloc(0)});
function model(){let time=0;const api=createLoopbackServingModel({artifact:built(),expectedSha256:built().manifest.htmlSha256,now:()=>time});
  return {api,time:n=>time=n};}
test('current in-memory fixture is exact-source closed, SDK-free, disabled and distinct from preserved consumed artifact',()=>{
  const a=built();assert.equal(a.manifest.status,'SOURCE_ONLY_NATIVE_DOM_UNRUN_NO_SDK');assert.equal(hash(a.html),a.manifest.htmlSha256);
  assert.equal(Buffer.byteLength(a.html),a.manifest.htmlBytes);assert.equal(a.manifest.nativeStages,10);
  assert(!a.manifest.sources.some(s=>s.source.startsWith('captured-sdk/')));
  for(const [k,value] of Object.entries(map())){assert(!k.startsWith('https:'));assert.match(value,/^data:text\/javascript;base64,/);}
  const old=readRepo('output/package8-native-browser-ui-source-r01/fixture.html');
  assert.equal(hash(old),'edb802e29b30b6b041474cb404bc65156fda13a4168aaa76b6478e2a388fb67f');assert.notEqual(hash(old),a.manifest.htmlSha256);
  assert.equal(readRepo('output/package8-native-browser-ui-source-r01/BROWSER_STARTED').toString().trim(),'ONE_BROWSER_ATTEMPT_NO_RETRY');
  const matrix=Buffer.from(map()['pal-fixture/matrix'].split(',')[1],'base64').toString();
  assert(!/sdkApp|sdkAuth|sdkStore|sdkFunctions|sdkStorage/.test(matrix));assert.match(matrix,/passed===7&&guard.stages.length===10/);
  assert.match(matrix,/NO_SDK\|NO_ACTIVATION/);assert.match(a.html,/connect-src 'none'/);
});
test('all embedded ESM parses UNLINKED without SDK evaluation and every dependency resolves inside the map',()=>{
  const sources=Object.fromEntries(Object.entries(map()).map(([k,v])=>[k,Buffer.from(v.split(',')[1],'base64').toString()]));
  const program="import fs from 'node:fs';import assert from 'node:assert/strict';import {SourceTextModule} from 'node:vm';const s=JSON.parse(fs.readFileSync(0,'utf8'));for(const[k,v]of Object.entries(s)){const m=new SourceTextModule(v,{identifier:k});assert.equal(m.status,'unlinked');for(const d of m.dependencySpecifiers)assert.ok(Object.hasOwn(s,d));}console.log('LOOPBACK_DOM_PARSE_ONLY_PASS');";
  const output=execFileSync(process.execPath,['--no-warnings','--experimental-vm-modules','--input-type=module','-e',program],
    {input:JSON.stringify(sources),encoding:'utf8',timeout:10000,maxBuffer:16384});assert.equal(output.trim(),'LOOPBACK_DOM_PARSE_ONLY_PASS');
});
test('unknown external dynamic cyclic and traversal dependencies or transformation drift refuse instead of fetching',()=>{
  const entry='tests/security-browser/package8-owned-draft.browser.mjs';
  for(const text of ["import x from 'https://example.invalid/x.js';","import x from '../../../outside.js';","import('./later.js');",
    "import/*comment*/('./later.js');","export\n{x}\nfrom 'https://example.invalid/x.js';"]){
    assert.throws(()=>buildLoopbackDomSource({readRepo:p=>p===entry?Buffer.from(text):readRepo(p)}),/LOOPBACK_DOM_SOURCE_DENIED/);}
  assert.throws(()=>buildLoopbackDomSource({readRepo:p=>p==='assets/js/linked-field-history-page.js'?Buffer.from("import x from './linked-field-history-page.js';"):readRepo(p)}),/LOOPBACK_DOM_SOURCE_DENIED/);
  assert.throws(()=>buildLoopbackDomSource({readRepo:p=>p.endsWith('package8-recovery.browser.mjs')?Buffer.from(readRepo(p).toString().replace('check(passed===7);','drift();')):readRepo(p)}),/LOOPBACK_DOM_SOURCE_DENIED/);
  assert.throws(()=>buildLoopbackDomSource({readRepo:p=>p==='index.html'?Buffer.from('missing'):readRepo(p)}),/LOOPBACK_DOM_SOURCE_DENIED/);
});
test('one model claim serves only exact bytes once, headers are no-store, no second model claim or reload succeeds',()=>{
  const m=model();assert.equal(m.api.handle(request()).status,410);assert.equal(m.api.claimForModel(),true);assert.equal(m.api.claimForModel(),false);
  const r=m.api.handle(request());assert.equal(r.status,200);assert.equal(r.body,built().html);assert.equal(r.headers['cache-control'],'no-store');
  assert.equal(m.api.handle(request()).status,410);m.api.close();assert.equal(m.api.claimForModel(),false);
});
test('wrong host path method query range cookies auth origin or body receives no fixture bytes and does not consume valid GET',()=>{
  for(const change of [{host:'localhost:41937'},{host:'0.0.0.0:41937'},{host:'127.0.0.1:41937.evil'},
    {path:'/'},{path:'/../index.html'},{path:LOOPBACK_DOM_ADDRESS.path+'?x=1'},{path:'/%70al-native-dom-r02.html'},
    {method:'HEAD'},{method:'POST'},{range:'bytes=0-'},{cookie:'private'},{authorization:'Bearer private'},{origin:'https://evil.invalid'},
    {bodyBytes:Buffer.from('x')}]){
    const m=model();m.api.claimForModel();const r=m.api.handle({...request(),...change});assert.notEqual(r.status,200);assert.equal(r.body,'');assert.equal(m.api.handle(request()).status,200);
  }
});
test('accessor symbol prototype and throwing proxy requests fail fixed without evaluating getters',()=>{
  for(const kind of ['accessor','symbol','prototype','proxy']){const m=model();m.api.claimForModel();let getters=0,r=request();
    if(kind==='accessor')Object.defineProperty(r,'host',{enumerable:true,get(){getters++;throw Error('PRIVATE');}});
    if(kind==='symbol')r[Symbol('extra')]=true;if(kind==='prototype')Object.setPrototypeOf(r,{extra:true});
    if(kind==='proxy')r=new Proxy(r,{ownKeys(){throw Error('PRIVATE');}});
    assert.deepEqual({status:m.api.handle(r).status,getters},{status:400,getters:0});assert.equal(m.api.handle(request()).status,200);
  }
});
test('expiry close invalid clocks and mismatched hashes refuse without binding a port or writing evidence',()=>{
  const m=model();m.api.claimForModel();m.time(60000);assert.equal(m.api.handle(request()).status,410);assert.equal(m.api.claimForModel(),false);
  const n=model();n.api.claimForModel();n.time(NaN);assert.equal(n.api.handle(request()).status,410);
  const backwards=model();backwards.time(100);backwards.api.claimForModel();backwards.time(99);assert.equal(backwards.api.handle(request()).status,410);
  assert.throws(()=>createLoopbackServingModel({artifact:built(),expectedSha256:'0'.repeat(64)}),/LOOPBACK_DOM_SOURCE_DENIED/);
  const source=readRepo('tools/package8-loopback-dom-source.mjs').toString();
  for(const forbidden of ["from 'node:http'","from 'node:net'",'createServer(','.listen(','writeFileSync(','mkdirSync(','execFile','spawn('])assert(!source.includes(forbidden),forbidden);
  assert.doesNotMatch(source,/\bimport\s*\(\s*['"`]/);
  assert.deepEqual(LOOPBACK_DOM_ADDRESS,{host:'127.0.0.1',port:41937,path:'/pal-native-dom-r02.html',maxLifetimeMs:60000});
});
