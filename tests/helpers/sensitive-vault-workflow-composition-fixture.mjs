// Synthetic composition only. No SDK, browser engine, callable transport,
// signature verification, network, Storage or Firestore acceptance is claimed.
// Reuses actual browser handlers/renderer and the pinned inactive server
// candidate, fresh-MFA actor policy, download policy and chained audit writer.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createRequire} from 'node:module';
import {buildVaultAuthCandidate} from '../../tools/package6-vault-auth-candidate.mjs';
const require=createRequire(import.meta.url);
const policy=require('../../functions-public-intake/sensitive-vault-policy.js');
const {createSensitiveVaultActorCandidate}=require('../../functions-public-intake/sensitive-vault-actor-candidate.js');
const page=fs.readFileSync(new URL('../../projects.html',import.meta.url),'utf8');
const candidate=buildVaultAuthCandidate();
function section(source,start,end){
  assert.equal(source.split(start).length,2,'unique source start: '+start);
  const a=source.indexOf(start),b=source.indexOf(end,a+start.length);assert.ok(b>a,'source end: '+end);return source.slice(a,b);
}
const browserSource=section(page,'  function sensitiveVaultFileStatus(file) {','  async function verifyExistingEmployeePayrollDocs(');
const serverSource=[
  section(candidate.source,'function text(value, max = 500) {','function hashToken('),
  section(candidate.source,'function safeFileName(value) {','function uploadRequest('),
  section(candidate.source,'async function requireFreshSensitiveVaultActor(auth) {','function requireVaultActor('),
  section(candidate.source,'function vaultRef(intakeId) {','async function writeInitialScanAuditOnce('),
  section(candidate.source,'exports.getSensitiveIntakeVaultV1 =','exports.requestIntakeCertificationDownloadV1 ='),
  section(candidate.source,'exports.requestSensitiveIntakeDownloadV1 =','exports.requestSensitiveFalsePositiveReviewV1 =')
].join('\n');
const NOW=Date.parse('2026-11-09T00:00:00.000Z');
const PURPOSE='Synthetic identity verification';
export const VAULT_COMPOSITION_SCOPE=Object.freeze({
  browserHandlers:['requestSensitiveVaultDownload','approveSensitiveQueueItem','loadSensitiveApprovalQueue','loadSensitiveVaultForReview'],
  serverRoutes:['requestSensitiveIntakeDownloadV1','approveSensitiveIntakeDownloadV1','listSensitiveVaultApprovalsV1','getSensitiveIntakeVaultV1'],
  serverCandidateState:candidate.state,baseSha256:candidate.baseSha256,syntheticOnly:true
});
function timestamp(ms){return Object.freeze({toMillis:()=>ms,toDate:()=>new Date(ms)});}
function copy(value){
  if(value===undefined||value===null||typeof value!=='object')return value;
  if(typeof value.toMillis==='function')return timestamp(value.toMillis());
  if(Array.isArray(value))return value.map(copy);
  return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,copy(v)]));
}
function deferred(){let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};}
class SyntheticDate extends Date{constructor(...args){super(...(args.length?args:[NOW]));}static now(){return NOW;}}
class SyntheticHttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
export function sensitiveVaultWorkflowCompositionFixture(){
  const rows=new Map(),profiles=new Map(),users=new Map(),auths=new Map(),objects=new Map();
  const calls=[],opened=[],messages=[],logs=[],events=[],signed=[],metadata=[];
  let counter=0,transactionWrites=0,failAudit=false,metadataHook,signHook;
  let currentUid='reviewer-1',intake='intake-1',modal=true,adminUiOverride=false;
  const holds=new Map();
  for(const [uid,role] of [['reviewer-1','office'],['admin-1','admin'],['admin-2','admin']]){
    const email=uid+'@example.invalid',profile={uid,email,role,accessLevel:role,accountState:'active',disabled:false,sensitiveVaultAccess:true};
    profiles.set(uid,profile);rows.set('users/'+uid,profile);
    users.set(uid,{uid,email,disabled:false,emailVerified:true,tokensValidAfterTime:new Date(0).toISOString(),multiFactor:{enrolledFactors:[{uid:'factor-1',factorId:'phone'}]}});
    auths.set(uid,{uid,token:{email,email_verified:true,auth_time:NOW/1000-30,iat:NOW/1000-30,exp:NOW/1000+600,firebase:{sign_in_second_factor:'phone',second_factor_identifier:'factor-1'}}});
  }
  for(const id of ['intake-1','intake-2']){
    const path='quarantine/newHireIntakes/'+id+'/payrollIdUploads/synthetic.pdf';
    const identity={path,generation:'123',size:9,contentType:'application/pdf',sha256:'a'.repeat(64)};
    rows.set('sensitiveIntakeVaults/'+id,{payrollIdFiles:[{name:'Synthetic '+id+'.pdf',type:'Social Security Card',path,malwareScanStatus:'clean',objectIdentity:identity}]});
    objects.set(path,{generation:'123',size:'9',contentType:'application/pdf',metadata:{palSha256:'a'.repeat(64)}});
  }
  const pathFor=id=>rows.get('sensitiveIntakeVaults/'+id).payrollIdFiles[0].path;
  function snapshot(path){return {id:path.split('/').at(-1),ref:ref(path),exists:rows.has(path),data:()=>copy(rows.get(path))};}
  function ref(path){return {path,id:path.split('/').at(-1),get:async()=>snapshot(path),
    update:async data=>{assert.ok(rows.has(path));rows.set(path,{...rows.get(path),...copy(data)});events.push({kind:'update',path});},
    create:async data=>{assert.equal(rows.has(path),false);rows.set(path,copy(data));events.push({kind:'create',path});}};}
  function query(name,filters=[],maximum=Infinity){return {
    where(field,operator,value){assert.equal(operator,'==');return query(name,[...filters,[field,value]],maximum);},
    limit(value){return query(name,filters,value);},
    get:async()=>({docs:[...rows].filter(([path,value])=>path.startsWith(name+'/')&&filters.every(([key,expected])=>value[key]===expected)).slice(0,maximum).map(([path])=>snapshot(path))})
  };}
  const db={collection:name=>({...query(name),doc:(id='synthetic-row-'+(++counter))=>ref(name+'/'+id),add:async value=>{const r=ref(name+'/synthetic-approval-'+(++counter));await r.create(value);return r;}}),
    runTransaction:async callback=>{
      const staged=[];let writing=false;
      const result=await callback({get:async r=>{assert.equal(writing,false,'reads precede transaction writes');return snapshot(r.path);},
        create:(r,value)=>{writing=true;assert.equal(rows.has(r.path),false);if(failAudit&&r.path.startsWith('sensitiveVaultAuditEvents/'))throw Error('PRIVATE synthetic audit failure');staged.push({kind:'create',path:r.path,value:copy(value)});},
        set:(r,value)=>{writing=true;staged.push({kind:'set',path:r.path,value:copy(value)});},
        update:(r,value)=>{writing=true;assert.ok(rows.has(r.path));staged.push({kind:'update',path:r.path,value:copy(value)});}});
      for(const item of staged){rows.set(item.path,item.kind==='update'?{...rows.get(item.path),...item.value}:item.value);transactionWrites++;events.push({kind:'commit',path:item.path});}
      return result;
    }};
  const server={exports:{},VAULT_RUNTIME:Object.freeze({}),onCall:(_options,handler)=>handler,
    HttpsError:SyntheticHttpsError,Date:SyntheticDate,crypto:{randomUUID:()=> 'synthetic-event-'+(++counter)},
    process:{env:{GCLOUD_PROJECT:'pal-safety-hub-staging',PAL_P6_VAULT_ACTIVATION_MODE:'enabled'}},
    createSensitiveVaultActorCandidate,db,...policy,
    FieldValue:{serverTimestamp:()=>timestamp(NOW)},Timestamp:{fromMillis:timestamp,fromDate:date=>timestamp(date.getTime())},
    console:{error:(...args)=>logs.push(['server',...args])},
    admin:{auth:()=>({getUser:async uid=>{assert.ok(users.has(uid));events.push({kind:'auth-read',uid});return copy(users.get(uid));}}),
      storage:()=>({bucket:()=>({file:path=>({
        getMetadata:async()=>{assert.ok(objects.has(path));metadata.push(path);const result=copy(objects.get(path));metadataHook?.();return [result];},
        getSignedUrl:async options=>{signed.push({path,options:copy(options)});events.push({kind:'synthetic-sign',path});signHook?.();return ['https://example.invalid/synthetic-vault/'+signed.length];}
      })})})}};
  vm.runInNewContext(serverSource,server,{filename:'inactive-vault-candidate-extract.js',timeout:1000});
  const routes={status:'getSensitiveIntakeVaultV1',download:'requestSensitiveIntakeDownloadV1',queue:'listSensitiveVaultApprovalsV1','approve-download':'approveSensitiveIntakeDownloadV1'};
  const rpc=route=>async data=>{
    // Synthetic transport supplies snapshotted Auth independently of browser
    // data. No signature validation is claimed. Never inject success replies.
    const entry={route,uid:currentUid,data:JSON.parse(JSON.stringify(data))};calls.push(entry);
    const hold=holds.get(route);if(hold)holds.delete(route);
    let result,error;
    try{result=await server.exports[routes[route]]({auth:copy(auths.get(entry.uid)),data:entry.data});entry.result=copy(result);}
    catch(caught){error=caught;entry.error={code:caught.code,message:caught.message};}
    if(hold){hold.ready.resolve();await hold.release.promise;if(hold.loseAck)throw Error('PRIVATE synthetic lost acknowledgement');}
    if(error)throw error;return {data:JSON.parse(JSON.stringify(result))};
  };
  let text='',html='';const target={get textContent(){return text;},set textContent(value){text=String(value);html='';},get innerHTML(){return html;},set innerHTML(value){html=String(value);text='';}};
  const purpose={value:PURPOSE};
  const scope={currentUser:{uid:currentUid},auth:{currentUser:{uid:currentUid}},employeeCenterAuthGeneration:0,
    // This older fixture isolates page helpers, not the journey mount. Its only
    // controller seam is a view reset; the app fixture shadows this with the
    // actual mounted controller and independently exercises its state changes.
    sensitiveDocumentJourney:{clear:lane=>{assert.equal(lane,'review');events.push({kind:'view-reset'});}},
    currentReviewIntake:()=>({id:intake}),requireSensitiveVaultPurpose:()=>purpose.value,
    isOfficeRole:()=>['office','admin'].includes(profiles.get(currentUid)?.role),isAdminRole:()=>adminUiOverride||profiles.get(currentUid)?.role==='admin',
    document:{getElementById:id=>id==='sensitive-vault-files'?target:id==='sensitive-vault-purpose'?purpose:id==='modal-newhire-review'?{classList:{contains:()=>modal}}:null},
    window:{open:(...args)=>{opened.push(args);events.push({kind:'open',url:args[0]});return {};}},toast:value=>messages.push(value),console:{error:(...args)=>logs.push(['browser',...args])},
    esc:value=>String(value??'').replace(/[&<>"']/g,'_'),
    getSensitiveIntakeVaultV1Callable:rpc('status'),requestSensitiveIntakeDownloadV1Callable:rpc('download'),
    listSensitiveVaultApprovalsV1Callable:rpc('queue'),approveSensitiveIntakeDownloadV1Callable:rpc('approve-download')};
  const browser=vm.createContext(scope);
  vm.runInContext('let sensitiveVaultDownloadGeneration=0,sensitiveApprovalRecoveryContextGeneration=0,selectedSensitiveVaultDownload=null;\n'+browserSource,browser,{filename:'actual-vault-browser-extract.js',timeout:1000});
  return {browser,rows,profiles,users,auths,objects,calls,opened,messages,logs,events,signed,metadata,target,purpose,
    scope:VAULT_COMPOSITION_SCOPE,pathFor,
    request:()=>browser.requestSensitiveVaultDownload(encodeURIComponent(pathFor(intake))),
    approve:id=>browser.approveSensitiveQueueItem('download',id),status:()=>browser.loadSensitiveVaultForReview(),queue:()=>browser.loadSensitiveApprovalQueue(),
    account(uid){assert.ok(auths.has(uid));currentUid=uid;browser.currentUser={uid};browser.auth.currentUser={uid};browser.employeeCenterAuthGeneration++;browser.clearSensitiveVaultView();purpose.value=PURPOSE;},
    intake(id){assert.ok(rows.has('sensitiveIntakeVaults/'+id));intake=id;browser.clearSensitiveVaultView();purpose.value=PURPOSE;},
    close(){modal=false;browser.clearSensitiveVaultView();},spoofAdminUi(){adminUiOverride=true;},
    setMode(mode){server.process.env.PAL_P6_VAULT_ACTIVATION_MODE=mode;},
    afterMetadata(fn){metadataHook=fn;},afterSign(fn){signHook=fn;},failAudit(){failAudit=true;},
    approvals:()=>[...rows].filter(([path])=>path.startsWith('sensitiveDownloadApprovals/')).map(([path,row])=>({id:path.split('/').at(-1),...copy(row)})),
    audits:()=>[...rows].filter(([path])=>path.startsWith('sensitiveVaultAuditEvents/')).map(([,row])=>copy(row)),
    writes:()=>transactionWrites,
    seedApproval({requesterUid=currentUid,approverUid='admin-2',state='approved'}={}){
      const id='synthetic-seeded-approval-'+(++counter);rows.set('sensitiveDownloadApprovals/'+id,{intakeId:intake,path:pathFor(intake),requesterUid,approverUid,purpose:PURPOSE,state,expiresAt:timestamp(NOW+60000)});return id;
    },
    holdReply(route,{loseAck=false}={}){assert.ok(routes[route]);assert.equal(holds.has(route),false);const h={ready:deferred(),release:deferred(),loseAck};holds.set(route,h);return {ready:h.ready.promise,release:()=>h.release.resolve()};},
    assertAuditChain(){let previous='';for(const row of this.audits()){assert.equal(row.previousHash,previous);assert.equal(policy.chainedAuditEvent(row,row.previousHash,row.occurredAt).eventHash,row.eventHash);previous=row.eventHash;}if(previous)assert.equal(rows.get('sensitiveVaultAuditState/head').eventHash,previous);}
  };
}
