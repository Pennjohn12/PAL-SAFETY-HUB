// In-memory ESM assembly only. Never emits files or evaluates native SDKs.
// All generated modules share ONE transaction/value-contract module identity.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDocumentIntakeTransactionSource} from './package6-document-intake-runtime-transaction-source.mjs';
import {buildDocumentIntakeRuntimeLedgerSource} from './package6-document-intake-runtime-ledger-source.mjs';
import {buildDocumentIntakeRuntimeBindingSource} from './package6-document-intake-runtime-binding-source.mjs';
const pins=Object.freeze({
  'package6-document-intake-runtime-transaction-source.mjs':'9be82df87b053030e9d0779b0ce50f397ed6897354dfba9693d606214c9a417d',
  'package6-document-intake-runtime-ledger-source.mjs':'5e352d0d15567c284f25f2e3bedbadd7dc9bc0bf45add445743675da6ce3054f',
  'package6-document-intake-runtime-binding-source.mjs':'843bd571b8b08f885d278cbd53bdbb1da4b7ec3982c41b42a6cf2e31825df513',
  'package6-document-flow-runtime-witness-source.mjs':'bc9b5614cef784f59d974fd2ba3f53df78516f5cb10029b102d80faa95b73535'
});
const sha=v=>createHash('sha256').update(v).digest('hex');
const denied=()=>{throw Error('P6_INTAKE_FACTORY_SOURCE_DENIED');};
export function buildDocumentIntakeFactorySource(read=name=>fs.readFileSync(new URL('./'+name,import.meta.url))){
  for(const [name,pin]of Object.entries(pins)){const b=read(name);if(!Buffer.isBuffer(b)||b.length>1048576||sha(b)!==pin)denied();}
  const transaction=buildDocumentIntakeTransactionSource(),ledger=buildDocumentIntakeRuntimeLedgerSource(),binding=buildDocumentIntakeRuntimeBindingSource();
  const entry='package6-document-intake-runtime-factories.generated.mjs';
  const files={
    'package6-document-intake-runtime-transaction-hook.generated.mjs':transaction.hookSource,
    'package6-document-intake-runtime-firestore-entry.generated.mjs':transaction.entrySource,
    'package6-document-intake-runtime-firestore-host.generated.mjs':transaction.hostSource,
    'package6-document-intake-runtime-ledger.generated.mjs':ledger.source,
    'package6-document-intake-runtime-binding.generated.mjs':binding.bindingSource,
    'package6-document-intake-runtime-journal-writer.generated.mjs':binding.writerSource,
    'package6-document-intake-runtime-witness.generated.mjs':
      "import {captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn} from './package6-document-flow-runtime-witness-source.mjs';\n"+transaction.witnessSource,
    [entry]:`import {prepareDocumentIntakeFirestoreHost} from './package6-document-intake-runtime-firestore-host.generated.mjs';
import {createDocumentIntakeRuntimeLedger} from './package6-document-intake-runtime-ledger.generated.mjs';
import {createDocumentIntakeOperationBinding} from './package6-document-intake-runtime-binding.generated.mjs';
import {createDocumentIntakeJournalWriter} from './package6-document-intake-runtime-journal-writer.generated.mjs';
import {installDocumentFlowCommitWitness} from './package6-document-intake-runtime-witness.generated.mjs';
export function createDocumentIntakeFactories(){
  return Object.freeze({prepareHost:prepareDocumentIntakeFirestoreHost,createLedger:createDocumentIntakeRuntimeLedger,
    createBinding:createDocumentIntakeOperationBinding,
    createWriter:({io})=>createDocumentIntakeJournalWriter({io,file:${JSON.stringify(binding.manifest.file)}}),
    installWitness:installDocumentFlowCommitWitness});
}
`
  };
  for(const source of Object.values(files))if(typeof source!=='string'||Buffer.byteLength(source)>262144)denied();
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({entry,inputs:pins,
    generatedFiles:Object.freeze(Object.entries(files).map(([name,source])=>Object.freeze({name,bytes:Buffer.byteLength(source),sha256:sha(source)}))),
    transactionInputs:transaction.manifest.inputs,ledgerInputs:ledger.manifest.inputs,bindingInputs:binding.manifest.inputs,
    executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,
    missing:Object.freeze(['COMPLETE_PINNED_EXECUTION_CLOSURE_AND_APPROVED_FRESH_HOST','NATIVE_LOADER_EXPORT_AND_TRANSPORT_ASSOCIATION',
      'ISOLATED_BACKEND_JOURNAL_ROOT_AND_OWNED_SHUTDOWN'])})});
}
