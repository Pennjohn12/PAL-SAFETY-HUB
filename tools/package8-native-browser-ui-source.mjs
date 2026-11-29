// Source-only closed artifact builder. Does NOT import/evaluate SDK/client code,
// initialize Firebase, open a browser or make a request. No package dependencies.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {PUBLIC_SDK_ROOT,PUBLIC_SDK_URLS} from './package8-public-sdk-source-capture.mjs';
const REPO=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
export const NATIVE_BROWSER_SOURCE_ROOT=path.join(REPO,'output','package8-native-browser-ui-source-r01');
const ENTRY='tests/security-browser/package8-recovery.browser.mjs';
const RECEIPT='8201df9efb7239ec06a043f886f82b905ad14525657db57ff4e361115bcb7590';
const hash=b=>createHash('sha256').update(b).digest('hex'),data=b=>'data:text/javascript;base64,'+Buffer.from(b).toString('base64');
const fail=()=>{throw Error('NATIVE_BROWSER_SOURCE_DENIED');};
function readContained(root,relative,cap){
  if(typeof relative!=='string'||relative.includes('\\')||relative.split('/').some(p=>!p||p==='.'||p==='..'))return fail();
  const target=path.join(root,...relative.split('/')),st=fs.lstatSync(target);
  if(!st.isFile()||st.isSymbolicLink()||st.size>cap||fs.realpathSync(target)!==target)return fail();return fs.readFileSync(target);
}
const BOOTSTRAP=`(()=>{
const guard={failed:false,finished:false,networkAttempts:0,violations:0,stages:[],timer:null};globalThis.__palNativeGuard=guard;
const fail=()=>{guard.failed=true;const out=document.getElementById('result');if(out){out.textContent='P8_NATIVE_BROWSER_UI_FAIL|NO_RETRY|NO_RELEASE_CREDIT';out.dataset.status='FAIL';}};
addEventListener('error',event=>{event.preventDefault();fail();});addEventListener('unhandledrejection',event=>{event.preventDefault();fail();});
document.addEventListener('securitypolicyviolation',()=>{guard.violations++;fail();});
const deny=()=>{guard.networkAttempts++;fail();throw Error('NATIVE_BROWSER_NETWORK_DENIED');};
for(const name of ['fetch','XMLHttpRequest','WebSocket','EventSource'])globalThis[name]=deny;
try{navigator.sendBeacon=deny;}catch{fail();}
guard.timer=setTimeout(()=>{if(!guard.finished)fail();},30000);
})();`;
const LAUNCH="import {runNativeRecoveryFixture} from 'pal-fixture/matrix'; await runNativeRecoveryFixture();";
export function buildNativeBrowserFixture({readRepo=relative=>readContained(REPO,relative,1048576),
  readSdk=relative=>readContained(PUBLIC_SDK_ROOT,relative,4194304)}={}){
  const imports={},sources=[],seen=new Set(),visiting=new Set();
  const receiptBytes=readSdk('manifest.json');if(hash(receiptBytes)!==RECEIPT)return fail();
  const receipt=JSON.parse(receiptBytes);if(receipt.files.length!==5||JSON.stringify(receipt.files.map(f=>f.url))!==JSON.stringify(PUBLIC_SDK_URLS))return fail();
  for(const f of receipt.files){
    if(!/^firebase-(app|auth|firestore|functions|storage)\.js$/.test(f.file))return fail();
    const source=readSdk(f.file);if(source.length!==f.bytes||hash(source)!==f.sha256||f.dynamicImportObserved||
      f.staticImports.some(url=>url!==PUBLIC_SDK_URLS[0]))return fail();
    imports[f.url]=data(source);sources.push({source:'captured-sdk/'+f.file,bytes:source.length,sha256:hash(source),derivedSha256:hash(source)});
  }
  const html=readRepo('index.html').toString('utf8'),start=html.indexOf('    async function submitActiveDocumentToProject()'),end=html.indexOf('    function escapeHtml(',start);
  if(start<0||end<=start||html.indexOf('    async function submitActiveDocumentToProject()',start+1)!==-1)return fail();
  const inline="export function createFixtureSubmit(ports){const {document,window,URLSearchParams,isLinkedInspection,palLinkedInspectionSubmission,PAL_LINKED_INSPECTION_SUBMISSION_MODE,getActiveDocumentForm}=ports;let palDocumentSubmissionInFlight=false;\n"+
    html.slice(start,end)+'\nreturn submitActiveDocumentToProject;}';
  imports['pal-fixture/inline-submit']=data(inline);
  sources.push({source:'index.html',bytes:Buffer.byteLength(html),sha256:hash(Buffer.from(html)),derivedSha256:hash(Buffer.from(inline))});
  function collect(relative){
    if(seen.has(relative))return;if(visiting.has(relative))return fail();
    if(relative!==ENTRY&&!/^assets\/js\/[A-Za-z0-9_-]+\.js$/.test(relative))return fail();
    visiting.add(relative);const raw=readRepo(relative),source=raw.toString('utf8');
    if(/\bimport\s*\(|\bexport[^\r\n]*\bfrom\s*['"]/.test(source))return fail();
    const lines=source.split(/\r?\n/),derived=lines.map(line=>{
      if(!/^\s*import\b/.test(line))return line;
      const m=/^import\s+([^;\r\n]+?)\s+from\s+(['"])([^'"\r\n]+)\2;$/.exec(line);if(!m)return fail();
      const spec=m[3];let key;
      if(PUBLIC_SDK_URLS.includes(spec)||spec==='pal-fixture/inline-submit')key=spec;
      else{
        if(!spec.startsWith('.')||spec.includes('\\')||spec.includes('?')||spec.includes('#'))return fail();
        const resolved=path.posix.normalize(path.posix.join(path.posix.dirname(relative),spec));
        collect(resolved);key='pal-local/'+resolved;
      }
      if(!Object.hasOwn(imports,key))return fail();return 'import '+m[1]+" from '"+key+"';";
    }).join('\n');
    const key=relative===ENTRY?'pal-fixture/matrix':'pal-local/'+relative;
    imports[key]=data(derived);sources.push({source:relative,bytes:raw.length,sha256:hash(raw),derivedSha256:hash(Buffer.from(derived))});
    visiting.delete(relative);seen.add(relative);
  }
  collect(ENTRY);
  const importMap=JSON.stringify({imports});
  const csp="default-src 'none'; base-uri 'none'; form-action 'none'; connect-src 'none'; script-src data: "+
    [BOOTSTRAP,importMap,LAUNCH].map(s=>"'sha256-"+createHash('sha256').update(s).digest('base64')+"'").join(' ');
  const artifact='<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="'+csp+'">'+
    '<title>PAL isolated native browser fixture</title><script>'+BOOTSTRAP+'</script><script type="importmap">'+importMap+'</script></head><body>'+
    '<h1>PAL isolated fixture — synthetic data only</h1><p>No app activation, account sign-in or live data.</p><output id="result" data-status="UNRUN">P8_NATIVE_BROWSER_UI_UNRUN</output><div id="fixture"></div>'+
    '<script type="module">'+LAUNCH+'</script></body></html>';
  return {html:artifact,manifest:{status:'PREPARED_SOURCE_ONLY_BROWSER_UNRUN',sdkVersion:'10.12.0',sourceCount:sources.length,
    htmlBytes:Buffer.byteLength(artifact),htmlSha256:hash(Buffer.from(artifact)),sdkReceiptSha256:RECEIPT,sources,
    networkPolicy:'CSP connect/default none; all imports embedded. Guarded page APIs deny. NOT OS/browser-background network attestation.',
    acceptance:'Native DOM plus captured SDK namespace import only; synthetic Auth/RPC. NOT real Auth/HTTP/JWT/MFA/server/rules or release acceptance.'}};
}
export function prepareNativeBrowserFixture(){
  const artifact=buildNativeBrowserFixture();if(fs.existsSync(NATIVE_BROWSER_SOURCE_ROOT))return fail();
  if(fs.realpathSync(path.dirname(NATIVE_BROWSER_SOURCE_ROOT))!==path.dirname(NATIVE_BROWSER_SOURCE_ROOT))return fail();
  fs.mkdirSync(NATIVE_BROWSER_SOURCE_ROOT,{mode:0o700});
  fs.writeFileSync(path.join(NATIVE_BROWSER_SOURCE_ROOT,'fixture.html'),artifact.html,{flag:'wx'});
  fs.writeFileSync(path.join(NATIVE_BROWSER_SOURCE_ROOT,'manifest.json'),JSON.stringify(artifact.manifest,null,2)+'\n',{flag:'wx'});
  return artifact.manifest;
}
export function claimNativeBrowserRun(expectedManifestSha256,{read=relative=>readContained(NATIVE_BROWSER_SOURCE_ROOT,relative,8388608),
  build=buildNativeBrowserFixture,write=(name,body)=>fs.writeFileSync(path.join(NATIVE_BROWSER_SOURCE_ROOT,name),body,{flag:'wx'})}={}){
  if(!/^[0-9a-f]{64}$/.test(expectedManifestSha256))return fail();
  const bytes=read('manifest.json');if(bytes.length>1048576||hash(bytes)!==expectedManifestSha256)return fail();
  const manifest=JSON.parse(bytes),html=read('fixture.html');if(html.length>8388608)return fail();
  if(hash(html)!==manifest.htmlSha256||html.length!==manifest.htmlBytes)return fail();
  const current=build();if(current.html!==html.toString('utf8'))return fail();
  // Invoke ONLY after separate browser/SDK import approval. A failed open still
  // consumes this marker; no retry, alternate browser, refresh or cleanup.
  write('BROWSER_STARTED','ONE_BROWSER_ATTEMPT_NO_RETRY\n');
  return {url:pathToFileURL(path.join(NATIVE_BROWSER_SOURCE_ROOT,'fixture.html')).href,htmlSha256:manifest.htmlSha256};
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    if(process.argv.length!==3||process.argv[2]!=='--prepare-source-only')fail();
    prepareNativeBrowserFixture();console.log('P8_NATIVE_BROWSER_SOURCE_PREPARED|NO_SDK_EXECUTION|BROWSER_UNRUN');
  }catch{console.log('P8_NATIVE_BROWSER_SOURCE_PREPARATION_FAIL|NO_RETRY');process.exitCode=1;}
}
