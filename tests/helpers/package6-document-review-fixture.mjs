// Synthetic extension for actual host scanner/approval/download composition.
// OIDC, PEM, HTTPS, timer, Auth and signed URL ports are MODELS, not security
// acceptance of Google signatures, transport, identity, IAM or real downloads.
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createDocumentJourneyFixture} from './package6-document-journey-fixture.mjs';
import {loadDocumentHost} from './package6-document-server-fixture.mjs';
import {buildDocumentInitiationSource} from '../../tools/package6-document-initiation-source.mjs';
export function createDocumentReviewFixture(options){
  const f=createDocumentJourneyFixture(options),users=new Map([[f.identity.uid,f.identity.user]]);let approvalSequence=0,certificateRequests=0,downloads=0,identityMode='valid';
  const admins={uid:'synthetic-admin-2',email:'synthetic-admin@example.invalid'};
  const adminUser={...structuredClone(f.identity.user),...admins};users.set(admins.uid,adminUser);
  f.rows.set('users/'+admins.uid,{...f.identity.profile,...admins,role:'admin',accessLevel:'admin',sensitiveVaultAccess:true});
  const employee={uid:'synthetic-employee-3',email:'synthetic-employee@example.invalid'};
  users.set(employee.uid,{...structuredClone(f.identity.user),...employee});
  f.rows.set('users/'+employee.uid,{...f.identity.profile,...employee,role:'employee',accessLevel:'employee',sensitiveVaultAccess:false});
  f.authApi.getUser=async uid=>{assert.ok(users.has(uid));return {...users.get(uid)};};
  const originalCollection=f.db.collection.bind(f.db);
  f.db.collection=name=>{
    const original=originalCollection(name);
    const query=(filters=[],limit=25)=>({where(field,op,value){assert.equal(op,'==');return query([...filters,[field,value]],limit);},limit(n){return query(filters,n);},
      async get(){return {docs:[...f.rows].filter(([path,value])=>path.startsWith(name+'/')&&filters.every(([k,v])=>value[k]===v)).slice(0,limit)
        .map(([path,value])=>({id:path.slice(name.length+1),ref:original.doc(path.slice(name.length+1)),data:()=>value}))};}});
    return {...original,...query(),async add(value){assert.equal(name,'sensitiveDownloadApprovals');const id='approval-model-'+(++approvalSequence),path=name+'/'+id;
      assert.equal(f.rows.has(path),false);const changes=[{kind:'add',path,value}],receipt=f.beforeWrites(changes);
      f.rows.set(path,value);f.mutations.push(changes[0]);f.afterWrites(receipt,changes);return original.doc(id);}};
  };
  const originalBucket=f.storage.bucket.bind(f.storage);
  f.storage.bucket=name=>{const original=originalBucket(name);return {...original,file:(path,options)=>{
    const raw=original.file(path,options);return {...raw,async getSignedUrl(spec){
      assert.equal(name,f.options.expectedBucket);assert.equal(spec.version,'v4');assert.equal(spec.action,'read');
      assert.ok(spec.queryParams.generation);downloads++;return ['https://download.example.invalid/modeled-generation-'+spec.queryParams.generation];
    }};
  }};};
  const certUrl='https://www.googleapis.com/oauth2/v1/certs',bearer='c3ludGhldGlj.aGVhZGVy.c2lnbmF0dXJl';
  f.options.OAuth2Client=class{
    constructor(options){this.transporter=options.transporter;}
    async verifyIdToken(request){
      assert.equal(request.idToken,bearer);assert.equal(request.audience,f.options.readAudience());
      await this.transporter.request({url:certUrl,retry:true});
      return {getPayload:()=>({iss:'https://accounts.google.com',aud:request.audience,email:identityMode==='wrong-principal'?'other@example.invalid':f.options.readScannerPrincipal(),
        email_verified:true,sub:'synthetic-scanner-subject',exp:Math.floor(f.options.now()/1000)+60})};
    }
  };
  f.options.setTimer=()=>({modelTimer:true});f.options.clearTimer=value=>assert.equal(value.modelTimer,true);
  f.options.httpsRequest=(url,options,callback)=>{
    certificateRequests++;assert.equal(url,certUrl);assert.equal(options.rejectUnauthorized,true);assert.equal(options.agent,false);
    const request=new EventEmitter();request.destroy=()=>{};request.end=()=>queueMicrotask(()=>{
      const response=new EventEmitter();response.statusCode=200;response.complete=true;response.destroy=()=>{};callback(response);
      response.emit('data',Buffer.from(JSON.stringify({synthetic:'-----BEGIN CERTIFICATE-----\nSYNTHETIC MODEL ONLY\n-----END CERTIFICATE-----'})));response.emit('end');
    });return request;
  };
  // Rebuild only synthetic handler registration with modeled verifier ports.
  const routes=loadDocumentHost(buildDocumentInitiationSource())(f.options);
  const authFor=uid=>{const user=users.get(uid);return {uid,token:{...f.identity.auth.token,email:user.email,firebase:{...f.identity.auth.token.firebase}}};};
  return {...f,routes,users,reviewerAuth:()=>authFor(f.identity.uid),adminAuth:()=>authFor(admins.uid),employeeAuth:()=>authFor(employee.uid),
    setIdentityMode:value=>identityMode=value,
    reviewCounts:()=>({certificateRequests,downloads,approvals:approvalSequence}),
    async scan(authorizationId){
      const grant=f.rows.get('publicIntakeUploadAuthorizations/'+authorizationId);assert.ok(grant);
      let reply;await routes.recordInitialScanResultV1({method:'POST',rawHeaders:['Authorization','Bearer '+bearer],body:{result:'clean',authorizationId,intakeId:f.intakeId,folder:'payrollIdUploads',
        scanObjectPath:grant.scanObjectPath,scanObjectGeneration:grant.scanObjectGeneration,sha256:grant.objectIdentity.sha256,clamVersion:'synthetic only',scannedAt:new Date().toISOString(),originalIdentity:grant.objectIdentity}},
        {status:code=>({json:body=>{reply={code,body};return reply;}})});return reply;
    }
  };
}
