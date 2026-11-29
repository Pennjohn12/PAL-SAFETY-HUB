// Inactive successor only. Preserve the exact native-qualified predecessor.
// Connect the existing read-only receipt reader; never call the finalizer to
// reconcile an unknown outcome and never grant retry/release/cleanup authority.
import path from 'node:path';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildDocumentInitiationSource} from './package6-document-initiation-source.mjs';
import {buildUploadReceiptReaderSource} from './package6-upload-receipt-reader-source.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
const PRIOR='0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7';
const RECEIPT='bfccd02c78204efac313db7d4e026dc2be2ee829a47153c166ca2eb496886ece';
const ENTRY='functions-public-intake/document-journey-host-with-recovery-candidate.js';
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_DOCUMENT_RECOVERY_SOURCE_DENIED');};
function once(source,before,after){if(source.split(before).length!==2)return deny();return source.replace(before,()=>after);}
export function buildDocumentRecoverySource(readPrior=buildDocumentInitiationSource,readReceipt=buildUploadReceiptReaderSource){
  const prior=readPrior();if(sha(JSON.stringify(prior))!==PRIOR)return deny();
  const receipt=readReceipt(),pool={},files={};if(sha(JSON.stringify(receipt))!==RECEIPT)return deny();
  function add(name,source){if(typeof source!=='string'||Object.hasOwn(pool,name)&&pool[name]!==source)return deny();pool[name]=source;}
  for(const [name,source]of Object.entries(prior.files))if(name!==prior.manifest.entry)add(name,source);
  for(const [name,source]of Object.entries(receipt.files))add(name,source);
  // The historical receipt is stored privately. Return only the validated
  // public projection, never an open spread that could disclose extra stored
  // notes, identities or bearer URLs. Apply to the shared helper so BOTH the
  // explicit reader and used-grant finalizer branch have the same boundary.
  // Preserve the pinned predecessor and its exact-version native evidence.
  const receiptPath='functions-public-intake/public-upload-receipt-candidate.js';
  pool[receiptPath]=once(pool[receiptPath],
    "record:{...receipt.record}};",
    "record:{path:identity.path,securityStatus:'quarantined',malwareScanStatus:'pending',downloadable:false}};");
  let host=prior.files[prior.manifest.entry];
  host=once(host,"const {createUploadScanQueueCandidate}=require('./public-upload-recovery-runtime-candidate');",
    "const {createUploadScanQueueCandidate}=require('./public-upload-recovery-runtime-candidate');\nconst {createUploadReceiptReaderCandidate}=require('./public-upload-receipt-reader-candidate');");
  host=once(host,'  const finalizer=upload.createFinalizer();',`  const finalizer=upload.createFinalizer();
  const receiptReader=createUploadReceiptReaderCandidate({
    readDocument:async (collection,id)=>{gate();const snap=await db.collection(collection).doc(id).get();gate();return snap;},
    HttpsError:p.HttpsError,readProjectId:project,readActivationMode:p.readActivationMode});`);
  host=once(host,"  callable('finalizePublicIntakeUploadV2',finalizer.finalize,120,'512MiB',10);",
    "  callable('finalizePublicIntakeUploadV2',finalizer.finalize,120,'512MiB',10);\n  callable('confirmPublicIntakeUploadV2',receiptReader.confirm,20,'256MiB',20);");
  add(ENTRY,host);
  function visit(name){
    if(Object.hasOwn(files,name))return;if(!Object.hasOwn(pool,name))return deny();files[name]=pool[name];
    if(name.endsWith('.json')){JSON.parse(files[name]);return;}new vm.Script(files[name]);
    for(const spec of inspectLegacyRequires(files[name])){
      if(['crypto','node:crypto','node:util'].includes(spec))continue;
      if(!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(target.startsWith('../')||target.startsWith('/'))return deny();if(!path.posix.extname(target))target+='.js';visit(target);
    }
  }
  visit(ENTRY);
  const routes=[...prior.manifest.routes];routes.splice(routes.indexOf('finalizePublicIntakeUploadV2')+1,0,'confirmPublicIntakeUploadV2');
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({entry:ENTRY,factory:prior.manifest.factory,
    routes:Object.freeze(routes),state:'INACTIVE_READ_ONLY_CONFIRMATION_SUCCESSOR_NOT_NATIVE_QUALIFIED',executionReady:false,
    priorNativeBundleSha256:PRIOR,receiptReader:Object.freeze({...receipt.manifest,
      publicRecordProjection:Object.freeze(['path','securityStatus','malwareScanStatus','downloadable']),
      files:Object.freeze(receipt.manifest.files.map(row=>Object.freeze({...row,
        bytes:Buffer.byteLength(pool[row.path]),sha256:sha(pool[row.path])})))}),
    files:Object.freeze(Object.keys(files).sort().map(name=>Object.freeze({path:name,bytes:Buffer.byteLength(files[name]),sha256:sha(files[name])}))),
    missingEvidence:Object.freeze([...prior.manifest.missingEvidence,'same-version receipt route native registration/transport/authority acceptance','same-live-session browser original grant retention and explicit read-only confirmation; not reload recovery'])})});
}
