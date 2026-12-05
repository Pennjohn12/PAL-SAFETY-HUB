// SOURCE-ONLY. Builds bytes in memory and models a handler; cannot bind/listen,
// start a child/browser, write an artifact/attempt marker, or import an SDK.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
const ROOT=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const MATRIX='tests/security-browser/package8-recovery.browser.mjs';
const DRAFT='tests/security-browser/package8-owned-draft.browser.mjs';
export const LOOPBACK_DOM_ADDRESS=Object.freeze({host:'127.0.0.1',port:41937,path:'/pal-native-dom-r02.html',maxLifetimeMs:60000});
const hash=b=>createHash('sha256').update(b).digest('hex');
const fail=()=>{throw Error('LOOPBACK_DOM_SOURCE_DENIED');};
const data=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
const read=relative=>{
  const p=path.join(ROOT,relative),s=fs.lstatSync(p);
  if(!s.isFile()||s.isSymbolicLink()||s.size>1048576||fs.realpathSync(p)!==p)return fail();return fs.readFileSync(p);
};
const BOOT=`(()=>{
const g={failed:false,finished:false,networkAttempts:0,violations:0,stages:[],timer:null};globalThis.__palNativeGuard=g;
g.publish=()=>{const r=document.getElementById('result'),out=document.getElementById('evidence');if(!r||!out)return;
try{out.textContent=JSON.stringify({status:r.dataset.status,text:r.textContent,stages:g.stages.slice(0,11),failed:g.failed,finished:g.finished,networkAttempts:g.networkAttempts,violations:g.violations});}catch{out.textContent='P8_EVIDENCE_UNAVAILABLE';}};
const fail=()=>{g.failed=true;const r=document.getElementById('result');if(r){r.textContent='P8_LOOPBACK_DOM_FAIL|NO_RETRY';r.dataset.status='FAIL';}g.publish();};
addEventListener('error',e=>{e.preventDefault();fail();});addEventListener('unhandledrejection',e=>{e.preventDefault();fail();});
document.addEventListener('securitypolicyviolation',()=>{g.violations++;fail();});
const deny=()=>{g.networkAttempts++;fail();throw Error('LOOPBACK_DOM_NETWORK_DENIED');};
for(const n of ['fetch','XMLHttpRequest','WebSocket','EventSource','Worker','SharedWorker','WebTransport','RTCPeerConnection']){
try{Object.defineProperty(globalThis,n,{value:deny,writable:false,configurable:false});}catch{fail();}}
try{Object.defineProperty(navigator,'sendBeacon',{value:deny,writable:false,configurable:false});}catch{fail();}
g.timer=setTimeout(()=>{if(!g.finished)fail();},30000);
})();`;
const LAUNCH="import {runOwnedDraftDomFixture} from 'pal-fixture/draft-matrix'; import {runNativeRecoveryFixture} from 'pal-fixture/matrix'; try {runOwnedDraftDomFixture(); await runNativeRecoveryFixture();} finally {globalThis.__palNativeGuard.publish();}";
const HELPERS=['employeeFormReuseSession','readEmployeeFormReuseActor','holdEmployeeFormReuseView','employeeFormReuseFresh',
  'handleEmployeeFormReuseAuthChange','captureEmployeeFormReusePageAccess','registerEmployeeFormReusePreview',
  'captureEmployeeFormReuseSubmission','applyEmployeeFormReuse','isOwnerBoundInspectionKey','inspectionDraftSession',
  'captureInspectionDraftPageAccess','handleInspectionDraftAuthChange','restoreInspectionDrafts','savePalFormLocally',
  'isPalSensitiveLocalSaveKey','inspectionDraftScope','collectNamedDocumentFields','formToJSON','fillForm','resetInspectionAttestation'];
function definition(html,name){
  const marker='    function '+name+'(',start=html.indexOf(marker);
  if(start<0||html.indexOf(marker,start+1)!==-1)return fail();
  const next=/\n    (?:async )?function /.exec(html.slice(start+marker.length));if(!next)return fail();
  return html.slice(start,start+marker.length+next.index);
}
function deriveMatrix(source){
  const sdkNames=['sdkApp','sdkAuth','sdkStore','sdkFunctions','sdkStorage'];
  for(const name of sdkNames){const pattern=new RegExp('^import \\* as '+name+" from 'https://www\\.gstatic\\.com/firebasejs/10\\.12\\.0/firebase-[a-z]+\\.js';$",'gm');
    if([...source.matchAll(pattern)].length!==1)return fail();source=source.replace(pattern,'');}
  const start=source.indexOf('    // Only namespace inspection: captured SDK functions are NEVER called.');
  const end=source.indexOf("    check(PAL_LINKED_FIELD_HISTORY_MODE==='disabled'",start);
  if(start<0||end<=start)return fail();source=source.slice(0,start)+source.slice(end);
  if(/\bsdk(?:App|Auth|Store|Functions|Storage)\b/.test(source))return fail();
  for(const [before,after] of [
    ["stage('CAPTURED_SDK_NAMESPACE_ONLY')","stage('DISABLED_SOURCE_GATES_NO_SDK')"],
    ['check(passed===7);','check(passed===7&&guard.stages.length===10);'],
    ['P8_NATIVE_BROWSER_UI_PASS|SDK_IMPORT_ONLY|SYNTHETIC_AUTH_RPC|7_CASES|NO_ACTIVATION','P8_LOOPBACK_DOM_PASS|SYNTHETIC_AUTH_RPC|10_STAGES|NO_SDK|NO_ACTIVATION'],
    ['P8_NATIVE_BROWSER_UI_FAIL|NO_RETRY|NO_RELEASE_CREDIT','P8_LOOPBACK_DOM_FAIL|NO_RETRY|NO_RELEASE_CREDIT']]){
    if(source.split(before).length!==2)return fail();source=source.replace(before,after);}
  const needle='const submit=createFixtureSubmit({document,window,URLSearchParams,isLinkedInspection,palLinkedInspectionSubmission:sender,';
  if(source.split(needle).length!==2)return fail();
  source=source.replace(needle,'const submit=createFixtureSubmit({fieldWorkflowWriteAllowed,FIELD_WORKFLOW_HOLD_MESSAGE,PAL_FIELD_WORKFLOW_DELIVERY_MODE,document,window,URLSearchParams,isLinkedInspection,palLinkedInspectionSubmission:sender,');
  source="import {fieldWorkflowWriteAllowed,FIELD_WORKFLOW_HOLD_MESSAGE,PAL_FIELD_WORKFLOW_DELIVERY_MODE} from '../../assets/js/field-workflow-delivery-policy.js';\n"+source;
  return source;
}
export function buildLoopbackDomSource({readRepo=read}={}){
  const imports={},sources=[],seen=new Set(),visiting=new Set();
  const html=readRepo('index.html').toString('utf8');
  const start=html.indexOf('    async function submitActiveDocumentToProject()'),end=html.indexOf('    function escapeHtml(',start);
  if(start<0||end<=start||html.indexOf('    async function submitActiveDocumentToProject()',start+1)!==-1)return fail();
  const submit="export function createFixtureSubmit(ports){const {fieldWorkflowWriteAllowed,FIELD_WORKFLOW_HOLD_MESSAGE,PAL_FIELD_WORKFLOW_DELIVERY_MODE,document,window,URLSearchParams,isLinkedInspection,palLinkedInspectionSubmission,PAL_LINKED_INSPECTION_SUBMISSION_MODE,getActiveDocumentForm}=ports;let palDocumentSubmissionInFlight=false;\n"+html.slice(start,end)+'\nreturn submitActiveDocumentToProject;}';
  const draft="export function createOwnedDraftHelpers(ports){const {document,window,localStorage,sessionStorage,URLSearchParams}=ports;\n"+
    HELPERS.map(name=>definition(html,name)).join('\n')+
    '\nreturn {restore:restoreInspectionDrafts,authChanged:handleInspectionDraftAuthChange,copyAuthChanged:handleEmployeeFormReuseAuthChange,save:savePalFormLocally,collect:formToJSON,access:captureEmployeeFormReusePageAccess};}';
  imports['pal-fixture/inline-submit']=data(submit);imports['pal-fixture/owned-draft']=data(draft);
  sources.push({source:'index.html',sha256:hash(html),bytes:Buffer.byteLength(html),submitSha256:hash(submit),draftSha256:hash(draft)});
  function collect(relative,key){
    if(seen.has(relative))return;if(visiting.has(relative))return fail();
    if(![MATRIX,DRAFT].includes(relative)&&!/^assets\/js\/[A-Za-z0-9_-]+\.js$/.test(relative))return fail();
    visiting.add(relative);const raw=readRepo(relative);let source=raw.toString('utf8');
    if(relative===MATRIX)source=deriveMatrix(source);
    if(/\bimport(?:\s|\/\*[\s\S]*?\*\/|\/\/[^\r\n]*(?:\r?\n|$))*\(|\bexport\s*(?:\{[\s\S]*?\}|\*)(?:\s+as\s+\w+)?\s*from\s*['"]/.test(source))return fail();
    const derived=source.split(/\r?\n/).map(line=>{
      if(!/^\s*import\b/.test(line))return line;
      const m=/^import\s+([^;\r\n]+?)\s+from\s+(['"])([^'"\r\n]+)\2;$/.exec(line);if(!m)return fail();
      let target=m[3];
      if(!['pal-fixture/inline-submit','pal-fixture/owned-draft'].includes(target)){
        if(!target.startsWith('.')||/[\\?#]/.test(target))return fail();
        const resolved=path.posix.normalize(path.posix.join(path.posix.dirname(relative),target));
        target='pal-local/'+resolved;collect(resolved,target);
      }
      if(!Object.hasOwn(imports,target))return fail();return 'import '+m[1]+" from '"+target+"';";
    }).join('\n');
    imports[key]=data(derived);sources.push({source:relative,bytes:raw.length,sha256:hash(raw),derivedSha256:hash(derived)});
    visiting.delete(relative);seen.add(relative);
  }
  collect(MATRIX,'pal-fixture/matrix');collect(DRAFT,'pal-fixture/draft-matrix');
  const map=JSON.stringify({imports}),csp="default-src 'none'; base-uri 'none'; form-action 'none'; connect-src 'none'; script-src data: "+
    [BOOT,map,LAUNCH].map(s=>"'sha256-"+createHash('sha256').update(s).digest('base64')+"'").join(' ');
  const artifact='<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="'+csp+'">'+
    '<title>PAL synthetic loopback DOM fixture</title><script>'+BOOT+'</script><script type="importmap">'+map+'</script></head><body>'+
    '<h1>Synthetic DOM fixture — no real accounts or SDK</h1><output id="result" data-status="UNRUN">P8_LOOPBACK_DOM_UNRUN</output><pre id="evidence">P8_EVIDENCE_UNRUN</pre><div id="fixture"></div>'+
    '<script type="module">'+LAUNCH+'</script></body></html>';
  return {html:artifact,manifest:{status:'SOURCE_ONLY_NATIVE_DOM_UNRUN_NO_SDK',htmlBytes:Buffer.byteLength(artifact),htmlSha256:hash(artifact),
    sources,sourceCount:sources.length,nativeStages:10,address:LOOPBACK_DOM_ADDRESS,
    limits:'Synthetic Auth/RPC/storage only. No real SDK/Auth/HTTP/JWT/rules/browser durability or background-network isolation proof. Old seven cases remain unrun.'}};
}
// Pure in-memory HTTP/lifetime contract ONLY: no http/net import, bind, timer,
// root/marker write, credential access or executable launcher is present.
export function createLoopbackServingModel({artifact,expectedSha256,now=()=>0}){
  if(!artifact||typeof artifact.html!=='string'||!/^[0-9a-f]{64}$/.test(expectedSha256)||hash(artifact.html)!==expectedSha256||
    artifact.manifest?.status!=='SOURCE_ONLY_NATIVE_DOM_UNRUN_NO_SDK'||artifact.manifest.htmlSha256!==expectedSha256||typeof now!=='function')return fail();
  const body=artifact.html;let claimed=false,served=false,closed=false,deadline=null,lastClock=-1;
  const headers=Object.freeze({'content-type':'text/html; charset=utf-8','cache-control':'no-store','referrer-policy':'no-referrer',
    'x-content-type-options':'nosniff','cross-origin-resource-policy':'same-origin','content-security-policy':"frame-ancestors 'none'"});
  const denied=status=>Object.freeze({status,headers,body:''});
  const clock=()=>{try{const n=now();if(!Number.isSafeInteger(n)||n<0||n<lastClock)return null;lastClock=n;return n;}catch{return null;}};
  return Object.freeze({
    claimForModel(){const n=clock();if(claimed||closed||n===null||n>Number.MAX_SAFE_INTEGER-60000)return false;
      claimed=true;deadline=n+60000;return true;},
    close(){closed=true;return true;},
    handle(request){
      const n=clock();if(closed||!claimed||n===null||n>=deadline){if(claimed)closed=true;return denied(410);}
      try{
        const keys=['method','path','host','range','cookie','authorization','origin','bodyBytes'];
        if(!request||![Object.prototype,null].includes(Object.getPrototypeOf(request))||Reflect.ownKeys(request).length!==keys.length)return denied(400);
        const v=Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(request,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error();return[k,d.value];}));
        if(v.method!=='GET')return denied(405);
        if(v.host!=='127.0.0.1:41937'||v.path!==LOOPBACK_DOM_ADDRESS.path)return denied(404);
        if([v.range,v.cookie,v.authorization,v.origin].some(v=>v!=='')||!Buffer.isBuffer(v.bodyBytes)||v.bodyBytes.length!==0)return denied(400);
        if(served)return denied(410);served=true;return Object.freeze({status:200,headers,body});
      }catch{return denied(400);}
    }
  });
}
