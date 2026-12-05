// Offline saved-page composition. Only fixture wiring is adapted; page code and
// current47-file host are unchanged. DOM/Auth/XHR/Storage/OIDC remain models.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
function replace(source,before,after){assert.equal(source.split(before).length,2,before);return source.replace(before,()=>after);}
function vmModules(){return [['sensitive-document-journey.js',['createSensitiveDocumentJourney']],['sensitive-upload-batch-recovery.js',['createSensitiveUploadBatchRecovery']],['sensitive-approval-recovery.js',['createSensitiveApprovalRecovery','createSensitiveApprovalRecoverySdkPort']],['sensitive-intake-upload-confirmation.js',['createSensitiveIntakeUploadConfirmation','createSensitiveIntakeUploadConfirmationSdkPort']]].map(([name,exports])=>'Object.assign(globalThis,(()=>{'+fs.readFileSync(new URL('../../assets/js/security/'+name,import.meta.url),'utf8').replaceAll('export function ','function ')+';return {'+exports.join(',')+'};})());').join('\n');}
async function prefix(name,end,change,exported){
 const base=new URL('../'+name,import.meta.url),raw=fs.readFileSync(base,'utf8'),i=raw.indexOf(end);assert.ok(i>0);
 let source=change(raw.slice(0,i));
 source=source.replaceAll('import.meta.url',JSON.stringify(base.href)).replace(/from '(\.\.?\/[^']+)'/g,(_,p)=>`from '${new URL(p,base).href}'`);
 return import('data:text/javascript;base64,'+Buffer.from(source+'\nexport {'+exported+'};').toString('base64'));
}
const {fixture,bundle}=await prefix('package6-document-download-lock-source.test.mjs','async function ready()',s=>replace(s,"import {buildDocumentDownloadLockSource} from '../tools/package6-document-download-lock-source.mjs';","import {buildDocumentCertificationSource as buildDocumentDownloadLockSource} from '../tools/package6-document-certification-source.mjs';"),'fixture,bundle');
assert.equal(bundle.manifest.files.length,47);
assert.equal(createHash('sha256').update(JSON.stringify(bundle)).digest('hex'),'4488b3135a1206e7b109ba281b3910568138ba630719f91f5bb5c9cba6c215b1');
const {browserFixture}=await prefix('package6-document-browser-journey.test.mjs','async function verifyJourney(',s=>{
 s=replace(s,'function browserFixture({loseFirstAck = false} = {})','function browserFixture(server, {loseFirstAck = false, enabled=true} = {})');
 s=replace(s,'const server = createDocumentJourneyFixture(), nodes =','const nodes =');
 s=replace(s,'window: {}, currentUser: null, auth:', 'window:{}, PAL_SENSITIVE_UPLOAD_CONFIRMATION_ENABLED:enabled, currentUser: null, auth:');
 s=replace(s,'  c.auth.app = c.linkedHistoryApp;','  c.auth.app = c.linkedHistoryApp;\n  vm.runInContext('+JSON.stringify(vmModules())+',c);');
 s=replace(s,"linkedHistoryGetFunctions: () => assert.fail('Inactive recovery must not construct Functions')","linkedHistoryGetFunctions: app => ({app})");
 s=replace(s,"linkedHistoryCallable: () => assert.fail('Inactive recovery must not construct an inspection callable')","linkedHistoryCallable: (_functions,name) => {assert.equal(name,'confirmPublicIntakeUploadV2');return async data=>{calls.push({kind:'confirm',data});const result=await server.routes[name]({data});replies.push(result);return vm.runInContext('('+JSON.stringify({data:result})+')',c);};}");
 return s;
},'browserFixture');
const {reviewerBrowser}=await prefix('package6-document-browser-review-journey.test.mjs',"test('actual browser review",s=>{
 const modules=[['sensitive-document-journey.js',['createSensitiveDocumentJourney']],['sensitive-upload-batch-recovery.js',['createSensitiveUploadBatchRecovery']],['sensitive-approval-recovery.js',['createSensitiveApprovalRecovery','createSensitiveApprovalRecoverySdkPort']]].map(([name,exports])=>'Object.assign(globalThis,(()=>{'+fs.readFileSync(new URL('../../assets/js/security/'+name,import.meta.url),'utf8').replaceAll('export function ','function ')+';return {'+exports.join(',')+'};})());').join('\n');
 s=replace(s,'  c.auth.app = c.linkedHistoryApp;','  c.auth.app = c.linkedHistoryApp;\n  vm.runInContext('+JSON.stringify(modules)+',c);');
 s=replace(s,'return {data: entry.result};',"return vm.runInContext('('+JSON.stringify({data:entry.result})+')',c);");
 s=replace(s,'PAL_SENSITIVE_APPROVAL_RECOVERY_ENABLED: false','PAL_SENSITIVE_APPROVAL_RECOVERY_ENABLED: true');
 s=replace(s,'currentUser: {uid: auth.uid}, auth:', 'onIdTokenChanged: (_auth, listener) => {assert.equal(typeof listener, "function");return ()=>{};}, currentUser: {uid: auth.uid}, auth:');
 s=replace(s,"linkedHistoryGetFunctions: () => assert.fail('Inactive recovery must not construct Functions')","linkedHistoryGetFunctions: app => ({app})");
 s=replace(s,"linkedHistoryCallable: () => assert.fail('Inactive recovery must not construct an inspection callable')","linkedHistoryCallable: (_functions, name) => {assert.equal(name, 'inspectSensitiveDownloadApprovalV1');return rpc(name);}");
 s=replace(s,"getSensitiveIntakeVaultV1Callable: rpc('getSensitiveIntakeVaultV1'),","requestIntakeCertificationDownloadV1Callable: rpc('requestIntakeCertificationDownloadV1'), getSensitiveIntakeVaultV1Callable: rpc('getSensitiveIntakeVaultV1'),");
 s=replace(s,'opened.push(args); return {};','opened.push(args); return null;');
 return replace(s,'return {calls, opened, messages, errors, nodes, target,','return {calls, opened, messages, errors, nodes, target, recover:()=>c.window.recoverSensitiveDownloadApproval(), certification:path=>c.window.requestCertificationDownload(encodeURIComponent(path)),');
},'reviewerBrowser');
export function createFullPageFixture({enabled=true,loseFirstAck=true,uniqueGrants=false}={}){
 const server=fixture();server.request=server.publicRequest;
 if(uniqueGrants){const collection=server.db.collection.bind(server.db);let id=0;server.db.collection=name=>{const original=collection(name);return {...original,doc:key=>original.doc(key??(`grant-combined-${++id}`))};};}
 return {server,upload:browserFixture(server,{loseFirstAck,enabled}),office:reviewerBrowser(server,server.reviewerAuth()),admin:reviewerBrowser(server,server.adminAuth()),
  async scan(id){const row=server.rows.get('publicIntakeUploadAuthorizations/'+id);let reply;
   await server.routes.recordInitialScanResultV1({method:'POST',rawHeaders:['Authorization','Bearer c3ludGhldGlj.aGVhZGVy.c2lnbmF0dXJl'],body:{result:'clean',authorizationId:id,intakeId:server.intakeId,folder:row.folder,scanObjectPath:row.scanObjectPath,scanObjectGeneration:row.scanObjectGeneration,sha256:row.objectIdentity.sha256,clamVersion:'synthetic only',scannedAt:new Date().toISOString(),originalIdentity:row.objectIdentity}}, {status:code=>({json:body=>{reply={code,body};return reply;}})});return reply;
  }};
}
