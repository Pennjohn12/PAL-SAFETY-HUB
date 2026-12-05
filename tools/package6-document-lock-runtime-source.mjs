// Inactive same-version assembly. Reads existing local sources; never writes a
// candidate, imports an SDK, creates a client, or authorizes execution/cleanup.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDocumentDownloadLockSource} from './package6-document-download-lock-source.mjs';
import {buildDocumentFlowLedgerAdaptationSource} from './package6-document-flow-runtime-ledger-adaptation.mjs';
import {buildDocumentLockTransportSource} from './package6-document-lock-transport-source.mjs';
import {buildDocumentFlowWitnessSource} from './package6-document-flow-runtime-witness-source.mjs';
const sha=value=>createHash('sha256').update(value).digest('hex');
const denied=()=>{throw Error('P6_DOCUMENT_LOCK_RUNTIME_SOURCE_DENIED');};
export const LOCK_RUNTIME_BUNDLE='f345046c620d2ccf1cfd090fde1d5edf4a2279ad4f34098ba267af0a970bc446';
const priorBundle='0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7';
const pins=Object.freeze({
  'package6-document-flow-runtime-plan.mjs':'a91350da9fa6591e48b603ccaf9b80dda1779c2423b9aa914d8adb56f52285f8',
  'package6-document-flow-runtime-matrix.mjs':'67210c5603ab5ed8e13248676a83ba2f99ee58af033d0c42f1be4f35e382e20b',
  'package6-document-flow-runtime-journal.mjs':'414f211e54080a550c6896fa30a069c9340d4ca69fab9bcc46010ff52dbc1f1e',
  'package6-document-lock-transport-source.mjs':'a80f597de82798a8890492559203055e7ff327be21c1c9386a1564c8743b46db',
  'package6-document-flow-runtime-firestore-host-source.mjs':'6fdd621c5a08c4097b65e6aced63b45bea0d73822ce99c3224725da7824fcf3e',
  'package6-document-flow-runtime-operation-binding.mjs':'e8cf1ef08a18f3ba0a224703ce2c981bd9a029eab56e5f21eb412b816ff6fba0',
  'package6-document-flow-runtime-witness-source.mjs':'bc9b5614cef784f59d974fd2ba3f53df78516f5cb10029b102d80faa95b73535',
  'package6-document-flow-runtime-ledger-adaptation.mjs':'d23703d0bbf14fd043a3a8828935596eb347c17e7612002c304a0e845b0e129b'
});
function once(source,from,to){if(source.split(from).length!==2)denied();return source.replace(from,()=>to);}
export function buildDocumentLockRuntimeSource(read=name=>fs.readFileSync(new URL('./'+name,import.meta.url)),build=buildDocumentDownloadLockSource){
  const bundle=build();if(sha(JSON.stringify(bundle))!==LOCK_RUNTIME_BUNDLE)denied();
  const sources=Object.fromEntries(Object.entries(pins).map(([name,pin])=>{
    const bytes=read(name);if(!Buffer.isBuffer(bytes)||bytes.length>262144||sha(bytes)!==pin)denied();return[name,bytes.toString('utf8')];
  }));
  let plan=once(sources['package6-document-flow-runtime-plan.mjs'],priorBundle,LOCK_RUNTIME_BUNDLE);
  // Distinct proposed root prevents an earlier fixture or receipt becoming an
  // accidental admission for this source. No directory is created here.
  plan=once(plan,'/pal-p6-document-flow-','/pal-p6-document-lock-flow-');
  const matrixName='package6-document-flow-runtime-matrix.mjs';
  let matrix=once(sources[matrixName],"['DOWNLOAD', 3, {sensitiveVaultAuditEvents: 1, sensitiveVaultAuditState: 1, sensitiveDownloadApprovals: 1}, [2], 0]",
    "['DOWNLOAD', 3, {sensitiveVaultAuditEvents: 1, sensitiveVaultAuditState: 1, sensitiveDownloadApprovals: 1}, [2, 1], 0]");
  matrix=once(matrix,"['REQUEST_APPROVAL:add', 'DOWNLOAD:approval-update']","['REQUEST_APPROVAL:add']");
  // These two reads are inside the existing one-attempt transaction. They are
  // not a direct compare-and-swap update and need no new receipt contract.
  matrix=once(matrix,'actorSetupIncluded: false, executionReady: false',
    'additionalDownloadTransactionReads: 2, downloadMaxAttempts: 1, actorSetupIncluded: false, executionReady: false');
  const ledger=buildDocumentFlowLedgerAdaptationSource();
  if(ledger.manifest.bundleSha256!==priorBundle)denied();
  const transport=buildDocumentLockTransportSource(),witness=buildDocumentFlowWitnessSource();
  const entry='package6-document-lock-runtime-factories.generated.mjs';
  const files={
    'package6-document-flow-runtime-plan.mjs':plan,
    [matrixName]:matrix,
    'package6-document-flow-runtime-journal.mjs':sources['package6-document-flow-runtime-journal.mjs'],
    'package6-document-flow-runtime-ledger.generated.mjs':ledger.source,
    'package6-document-lock-transport.generated.mjs':transport.source,
    'package6-document-lock-witness.generated.mjs':
      "import {captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn} from './package6-document-flow-runtime-witness-source.mjs';\n"+witness.source,
    [entry]:`import {prepareDocumentFlowJourneyPlan} from './package6-document-flow-runtime-plan.mjs';
import {createDocumentFlowJourneyJournal} from './package6-document-flow-runtime-journal.mjs';
import {createDocumentFlowRuntimeLedger} from './package6-document-flow-runtime-ledger.generated.mjs';
import {createDocumentLockTransportGuard} from './package6-document-lock-transport.generated.mjs';
import {prepareDocumentFlowFirestoreHost} from './package6-document-flow-runtime-firestore-host-source.mjs';
import {createDocumentFlowOperationBinding} from './package6-document-flow-runtime-operation-binding.mjs';
import {installDocumentFlowCommitWitness} from './package6-document-lock-witness.generated.mjs';
export function createDocumentLockFactories(){return Object.freeze({
  preparePlan:prepareDocumentFlowJourneyPlan,createJournal:createDocumentFlowJourneyJournal,createLedger:createDocumentFlowRuntimeLedger,
  createTransport:createDocumentLockTransportGuard,prepareHost:prepareDocumentFlowFirestoreHost,
  createBinding:createDocumentFlowOperationBinding,installWitness:installDocumentFlowCommitWitness
});}
`
  };
  return Object.freeze({bundle,files:Object.freeze(files),manifest:Object.freeze({
    bundleSha256:LOCK_RUNTIME_BUNDLE,entry:bundle.manifest.entry,applicationFiles:45,routes:13,
    priorBundleSha256:priorBundle,inputs:pins,factoryEntry:entry,transport:transport.manifest,
    files:Object.freeze(Object.entries(files).map(([name,source])=>Object.freeze({name,bytes:Buffer.byteLength(source),sha256:sha(source)}))),
    ledger:Object.freeze({...ledger.manifest,bundleSha256:LOCK_RUNTIME_BUNDLE}),
    canonical:Object.freeze({applicationWrites:31,applicationPaths:13,auditEventPaths:8,objectPaths:2,separateIntakeSeedWrites:1,
      downloadTransactionWrites:Object.freeze([2,1]),downloadTransactionReads:2,downloadMaxAttempts:1,directConsumeWrites:0}),
    scope:'CANONICAL_ONLY_NOT_DENIAL_OR_ACTOR_SETUP_ALLOWANCE',
    nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
    missing:Object.freeze(['NATIVE_PROTECTED_WORKFLOW_OWNER_AND_SUPERVISOR','ACTOR_SETUP_AND_DENIAL_OPERATION_BUDGETS',
      'ISOLATED_AUDIT_HEAD_AND_GLOBAL_APPROVAL_QUERY_SCOPE','ACTUAL_AUTH_STORAGE_SCANNER_AND_TRANSPORT_BINDINGS',
      'FULL_NATIVE_COMMIT_OBJECT_JOURNAL_AND_CLOSURE_EVIDENCE','EXACT_EXECUTION_APPROVAL'])
  })});
}
