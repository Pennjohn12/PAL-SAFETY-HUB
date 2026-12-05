// Separate inactive successor. The accepted 43-file ten-route bundle is untouched.
import path from 'node:path';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildDocumentServerSource} from './package6-document-server-source.mjs';
import {buildUploadInitiationSource} from './package6-upload-initiation-source.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex'),deny=()=>{throw Error('P6_DOCUMENT_INITIATION_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)return deny();return s.replace(a,()=>b);};
export function buildDocumentInitiationSource(){
  const prior=buildDocumentServerSource();if(sha(JSON.stringify(prior))!=='53775129c016e203b667ec8a1a79bb94c1082a4b686cbcd26cdb01ba2b606fd1')return deny();
  const initiation=buildUploadInitiationSource(),entry='functions-public-intake/document-journey-host-with-initiation-candidate.js';
  let host=prior.files[prior.manifest.entry];
  host=once(host,"const {createUploadScanQueueCandidate}=require('./public-upload-recovery-runtime-candidate');",
    "const {createUploadScanQueueCandidate}=require('./public-upload-recovery-runtime-candidate');\nconst {createUploadInitiationCandidate}=require('./public-upload-initiation-candidate');");
  host=once(host,'const wrapped=Object.freeze({async getMetadata()',
    'const wrapped=Object.freeze({async createResumableUpload(spec){gate();const value=await raw.createResumableUpload(spec);gate();return value;},async getMetadata()');
  host=once(host,'  const finalizer=upload.createFinalizer();',`  const finalizer=upload.createFinalizer();
  const initiation=createUploadInitiationCandidate({db,bucket:bucket(p.expectedBucket),FieldValue:p.FieldValue,Timestamp:p.Timestamp,HttpsError:p.HttpsError,
    readProjectId:project,readActivationMode:p.readActivationMode,now:p.now,expectedBucket:p.expectedBucket});`);
  host=once(host,"  callable('finalizePublicIntakeUploadV2',finalizer.finalize,120,'512MiB',10);",
    "  callable('createPublicIntakeUploadV2',initiation.createPublicIntakeUploadV2,60,'256MiB',20);\n  callable('finalizePublicIntakeUploadV2',finalizer.finalize,120,'512MiB',10);");
  host=once(host,'// No grant issuer/upload initiation, app initialization, deployed IAM/rules,',
    '// Inactive upload initiation is included; no app initialization, deployed IAM/rules,');
  const pool={...prior.files,[entry]:host,[initiation.manifest.entry]:initiation.source},files={};delete pool[prior.manifest.entry];
  function visit(name){
    if(Object.hasOwn(files,name))return;if(!Object.hasOwn(pool,name))return deny();files[name]=pool[name];
    if(name.endsWith('.json')){JSON.parse(files[name]);return;}new vm.Script(files[name]);
    for(const spec of inspectLegacyRequires(files[name])){if(['crypto','node:crypto','node:util'].includes(spec))continue;
      if(!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(target.startsWith('../')||target.startsWith('/'))return deny();if(!path.posix.extname(target))target+='.js';visit(target);}
  }
  visit(entry);
  const routes=[...prior.manifest.routes];routes.splice(routes.indexOf('finalizePublicIntakeUploadV2'),0,'createPublicIntakeUploadV2');
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({entry,factory:prior.manifest.factory,routes:Object.freeze(routes),executionReady:false,
    state:'INACTIVE_SUCCESSOR_NOT_NATIVE_OR_DEPLOYMENT_QUALIFIED',priorNativeBundleSha256:'53775129c016e203b667ec8a1a79bb94c1082a4b686cbcd26cdb01ba2b606fd1',
    initiation: initiation.manifest,files:Object.freeze(Object.keys(files).sort().map(name=>({path:name,bytes:Buffer.byteLength(files[name]),sha256:sha(files[name])}))),
    missingEvidence:prior.manifest.missingRuntimeEvidence})});
}
