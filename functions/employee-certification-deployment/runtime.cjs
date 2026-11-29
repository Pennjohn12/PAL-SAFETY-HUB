'use strict';

// Standalone Cloud Run runtime candidate. Nothing is configured or started on
// import. This source is not referenced by any existing Firebase codebase.
const { createServer } = require('node:http');
const { spawn } = require('node:child_process');
const { readFileSync } = require('node:fs');
const { createHash } = require('node:crypto');
const { createEmployeeCertificationFullStagingDraft } = require('../employee-certification-full-staging-draft');
const { createEmployeeCertificationStagingHttp } = require('../employee-certification-staging-http');

const PROJECT='pal-safety-hub-staging';
const HOST='pal-employee-cert-validation';
const WORKER='pal-employee-cert-scan-validation';
const REPORT='/private/employee-cert/report';
const DB=/^employee-cert-validation-[a-z0-9-]{1,28}$/;
const BUCKET=/^pal-safety-hub-staging-[a-z0-9-]+-employee-cert$/;
const KEY=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const ACCOUNT=/^[a-z][a-z0-9-]{4,28}@pal-safety-hub-staging\.iam\.gserviceaccount\.com$/;
const GCP_HTTPS=/^https:\/\/[a-z0-9-]+\.(?:a|[a-z]+-[a-z]+[0-9])\.run\.app$/;
const reject=()=>{throw Error('Employee staging runtime configuration refused.');};
const sha=value=>createHash('sha256').update(value).digest('hex');
function instant(value) {
  if (typeof value!=='string'||value.length!==24||!Number.isFinite(Date.parse(value))
      ||new Date(value).toISOString()!==value) reject();
  return Date.parse(value);
}
function pinManifest(text, expectedSha, runtime, now) {
  if (typeof text!=='string'||Buffer.byteLength(text)>8192||typeof expectedSha!=='string'
     ||!/^[a-f0-9]{64}$/.test(expectedSha)||sha(text)!==expectedSha) reject();
  const m=JSON.parse(text);
  const keys=['schema','projectId','mode','databaseId','bucketName','startsAt','expiresAt','hostAudience',
    'workerAudience','hostPrincipal','scannerPrincipal','runnerPrincipal','officeUid','fixtures'];
  if (Object.keys(m).length!==keys.length||!keys.every(k=>Object.hasOwn(m,k))||m.schema!==1||m.projectId!==PROJECT
      ||m.mode!=='synthetic-fixture-only'||!DB.test(m.databaseId)||!BUCKET.test(m.bucketName)
      ||![m.hostAudience,m.workerAudience].every(v=>typeof v==='string'&&GCP_HTTPS.test(v))
      ||m.hostAudience===m.workerAudience
      ||!m.hostAudience.startsWith('https://'+HOST+'-')
      ||!m.workerAudience.startsWith('https://'+WORKER+'-')
      ||![m.hostPrincipal,m.scannerPrincipal,m.runnerPrincipal].every(v=>typeof v==='string'&&ACCOUNT.test(v))
      ||new Set([m.hostPrincipal,m.scannerPrincipal,m.runnerPrincipal]).size!==3
      ||typeof m.officeUid!=='string'||!UID.test(m.officeUid)||!Array.isArray(m.fixtures)||m.fixtures.length!==2
      ||runtime.K_SERVICE!==(runtime.PAL_ROLE==='host'?HOST:WORKER)||!['host','worker'].includes(runtime.PAL_ROLE)
      ||runtime.GOOGLE_CLOUD_PROJECT!==PROJECT||runtime.PAL_MODE!==m.mode
      ||typeof runtime.K_REVISION!=='string'||!runtime.K_REVISION.startsWith(runtime.K_SERVICE+'-')
      ||['GOOGLE_APPLICATION_CREDENTIALS','FIRESTORE_EMULATOR_HOST','FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST']
        .some(name=>runtime[name]!==undefined)) reject();
  const start=instant(m.startsAt), end=instant(m.expiresAt);
  if (end<=start||end-start>25*60000||instant(now())>=end) reject();
  const ids=['ownerUid','employeeId','submissionId','authorizationId'];
  for (const row of m.fixtures) {
    if (!row||Object.keys(row).length!==4||!ids.every(k=>typeof row[k]==='string'&&(k==='ownerUid'?UID:KEY).test(row[k]))
       ||row.ownerUid===m.officeUid) reject();
    Object.freeze(row);
  }
  if (ids.some(k=>m.fixtures[0][k]===m.fixtures[1][k])) reject();
  Object.freeze(m.fixtures);
  return Object.freeze(m);
}
function readBearer(value) {
  const token=typeof value==='string'&&/^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)(?![\s\S])/.exec(value);
  if (!token||value.length>8192) reject();
  return token[1];
}
function boundedBody(req) {
  return (async()=>{
    const pieces=[];
    let count=0;
    for await(const chunk of req) {
      count+=chunk.length;
      if (count>8192) reject();
      pieces.push(chunk);
    }
    return Buffer.concat(pieces,count);
  })();
}
function clamavBytes(bytes) {
  if (!Buffer.isBuffer(bytes)||!bytes.length||bytes.length>=25*1024*1024) reject();
  return new Promise(resolve=>{
    // Database is supplied by a separately pinned read-only image layer. No
    // downloader, live signature updater, shell or file deletion is invoked.
    const child=spawn('clamscan',['--database=/pal-signatures','--no-summary','-'],
      {stdio:['pipe','ignore','ignore'],shell:false,timeout:90000,killSignal:'SIGKILL'});
    let failure=false;
    child.once('error',()=>{failure=true;resolve('error');});
    child.stdin.on('error',()=>{failure=true;});
    child.once('close',(status,signal)=>resolve(!failure&&!signal&&status===0?'clean':
      !failure&&!signal&&status===1?'infected':'error'));
    child.stdin.end(bytes);
  });
}
async function start(runtime=process.env) {
  const now=()=>new Date().toISOString();
  if (typeof runtime.PAL_RUN_MANIFEST!=='string') reject();
  const m=pinManifest(runtime.PAL_RUN_MANIFEST,runtime.PAL_RUN_MANIFEST_SHA256,runtime,now);
  const { initializeApp }=require('firebase-admin/app');
  const { getAuth }=require('firebase-admin/auth');
  const { getFirestore }=require('firebase-admin/firestore');
  const { Storage }=require('@google-cloud/storage');
  const { GoogleAuth, OAuth2Client }=require('google-auth-library');
  const { bindLinkedFieldSessionAuth }=require('../../functions/linked-field-session-service');
  const { createSensitiveVaultActorCandidate }=require('../../functions-public-intake/sensitive-vault-actor-candidate');
  const { createScannerOidcRequestVerifier }=require('../../functions-public-intake/scanner-oidc-request-verifier-candidate');
  const identity=new GoogleAuth({projectId:PROJECT});
  const role=runtime.PAL_ROLE;
  const credentialInfo=await identity.getCredentials();
  if (credentialInfo?.client_email!==(role==='host'?m.hostPrincipal:m.scannerPrincipal)) reject();
  const app=initializeApp({projectId:PROJECT});
  const authApi=getAuth(app);
  const db=getFirestore(app,m.databaseId);
  const bucket=new Storage({projectId:PROJECT,retryOptions:{autoRetry:false,maxRetries:0}}).bucket(m.bucketName);
  const oauth=new OAuth2Client();
  const active=()=>runtime.PAL_MODE===m.mode&&instant(now())>=instant(m.startsAt)&&instant(now())<instant(m.expiresAt);
  // The internal business bridge uses its validation-host identifier for its
  // closed synthetic admission; runtime K_SERVICE is separately pinned above
  // to the distinct host or worker service and cannot be supplied by a request.
  const admission=()=>active()?{...m,serviceId:HOST}:null;
  const callbackVerifier=createScannerOidcRequestVerifier({
    verifyIdToken:options=>oauth.verifyIdToken(options),readAudience:()=>m.hostAudience,
    readScannerPrincipal:()=>m.scannerPrincipal,readActivationMode:()=>active()?'enabled':'disabled',
    readProjectId:()=>PROJECT,now:()=>Date.now()
  });
  const draft=createEmployeeCertificationFullStagingDraft({now, readRuntime:admission,
    fixtures:m.fixtures,officeUid:m.officeUid,bucket,bucketName:m.bucketName,db,authApi,
    bindEmployeeSession:bindLinkedFieldSessionAuth,
    createReviewActor:({authApi,readProfile,nowSeconds})=>createSensitiveVaultActorCandidate({
      authApi,readProfile,now:nowSeconds,readActivationMode:()=>active()?'enabled':'disabled'
    }),
    scanner:{scannerPrincipal:m.scannerPrincipal,verifyRequest:request=>callbackVerifier.verifyRequest(request)},
    readJob:async sid=>{
      if (role!=='worker'||!active()) reject();
      const job=await db.doc('employeeCertificationScanJobs/'+sid).get();
      if (!job.exists) reject();
      return job.data();
    },
    scanBytes:bytes=>{
      if (role!=='worker'||!active()) reject();
      return clamavBytes(bytes);
    },
    sendVerifiedReport:async report=>{
      if (role!=='worker'||!active()) reject();
      const client=await identity.getIdTokenClient(m.hostAudience);
      const token=await client.idTokenProvider.fetchIdToken(m.hostAudience);
      if (!active()) reject();
      // Platform verifier uses X-Serverless-Authorization; retain the same
      // independently verified OIDC token in Authorization for the app verifier.
      const response=await fetch(m.hostAudience+REPORT,{method:'POST',redirect:'error',signal:AbortSignal.timeout(20000),
        headers:{'Authorization':'Bearer '+token,'X-Serverless-Authorization':'Bearer '+token,'Content-Type':'application/json'},
        body:JSON.stringify(report)});
      if (!response.ok) reject();
    }
  });
  const http=createEmployeeCertificationStagingHttp({role,bridge:draft,requireAdmission:()=>active(),
    verifyUserContext:async req=>{
      if (role!=='host'||!active()) reject();
      const user=await authApi.verifyIdToken(readBearer(req.headers['x-pal-employee-auth']),true);
      if (!active()) reject();
      return {uid:user.uid,token:user};
    },
    verifyWorkerInvoker:async req=>{
      if (role!=='worker'||!active()) reject();
      const ticket=await oauth.verifyIdToken({idToken:readBearer(req.headers.authorization),audience:m.workerAudience});
      const p=ticket.getPayload();
      return active()&&p?.email_verified===true&&p.email===m.runnerPrincipal;
    }
  });
  const port=Number(runtime.PORT||8080);
  if (!Number.isSafeInteger(port)||port<1||port>65535) reject();
  return createServer({requestTimeout:120000,headersTimeout:7000,maxHeaderSize:16384},async(req,res)=>{
    try {
      // CUA/browser use is not required for this service; the privately
      // authenticated synthetic runner supplies both distinct credentials.
      if (req.method!=='POST'||typeof req.url!=='string'||req.url.length>128||!active()) reject();
      req.originalUrl=req.url;
      req.path=req.url.split('?')[0];
      req.rawBody=await boundedBody(req);
      await http(req,res);
    } catch {
      res.statusCode=403;
      res.setHeader('Cache-Control','private, no-store, max-age=0');
      res.end();
    }
  }).listen(port,'0.0.0.0');
}
if (require.main===module) {
  start().catch(()=>{process.stderr.write('Employee staging runtime did not start.\n');process.exitCode=1;});
}
module.exports={pinManifest};
